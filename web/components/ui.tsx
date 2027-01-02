"use client";
import { createContext, useCallback, useContext, useEffect, useId, useMemo, useState } from "react";
import type { ReactNode } from "react";

/* ------------------------------------------------------------------ */
/* Icons（内联 SVG，避免额外依赖）                                      */
/* ------------------------------------------------------------------ */
const PATHS: Record<string, string> = {
  menu: "M4 7h16M4 12h16M4 17h16",
  dashboard: "M3 3h7v7H3zM14 3h7v4h-7zM14 10h7v11h-7zM3 13h7v8H3z",
  tasks: "M4 6h16M4 12h16M4 18h10",
  approvals: "M9 12l2 2 4-4M12 3l7 4v5c0 4-3 7-7 9-4-2-7-5-7-9V7z",
  settings: "M12 15a3 3 0 100-6 3 3 0 000 6zM19 12a7 7 0 00-.1-1.2l2-1.5-2-3.4-2.3 1a7 7 0 00-2-1.2L14.2 3h-4l-.4 2.7a7 7 0 00-2 1.2l-2.3-1-2 3.4 2 1.5A7 7 0 005.4 12c0 .4 0 .8.1 1.2l-2 1.5 2 3.4 2.3-1a7 7 0 002 1.2l.4 2.7h4l.4-2.7a7 7 0 002-1.2l2.3 1 2-3.4-2-1.5c.1-.4.1-.8.1-1.2z",
  play: "M8 5l11 7-11 7z",
  pause: "M8 5v14M16 5v14",
  stop: "M6 6h12v12H6z",
  plus: "M12 5v14M5 12h14",
  refresh: "M20 11a8 8 0 10-2.3 5.7M20 5v6h-6",
  arrow: "M5 12h14M13 6l6 6-6 6",
  graph: "M6 4v10a4 4 0 004 4h8M6 4a2 2 0 100 4 2 2 0 000-4zm12 14a2 2 0 100 4 2 2 0 000-4zM18 4a2 2 0 100 4 2 2 0 000-4z",
  shield: "M12 3l7 4v5c0 4-3 7-7 9-4-2-7-5-7-9V7z",
  bolt: "M13 2L4 14h6l-1 8 9-12h-6z",
  search: "M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3",
  check: "M4 12l5 5L20 6",
  x: "M6 6l12 12M18 6L6 18",
  chevron: "M9 6l6 6-6 6",
  chevronLeft: "M15 6l-6 6 6 6",
  chevronRight: "M9 6l6 6-6 6",
  clock: "M12 21a9 9 0 100-18 9 9 0 000 18zM12 7v5l3 2",
  target: "M12 21a9 9 0 100-18 9 9 0 000 18zM12 16a4 4 0 100-8 4 4 0 000 8zM12 12h.01",
  server: "M4 4h16v6H4zM4 14h16v6H4zM7 7v.01M7 17v.01",
  bug: "M9 4l1.5 2M15 4l-1.5 2M6 9h12M6 15h12M12 6a5 5 0 015 5v3a5 5 0 01-10 0v-3a5 5 0 015-5zM4 13h2M18 13h2M5 19l2-2M19 19l-2-2",
  lock: "M6 11h12v9H6zM9 11V8a3 3 0 016 0v3",
  activity: "M3 12h4l3 8 4-16 3 8h4",
  chat: "M21 12a8 8 0 01-11.6 7.1L4 21l1.9-5.4A8 8 0 1121 12z",
  moon: "M20 14.5A8.5 8.5 0 019.5 4a7 7 0 1010.5 10.5z",
  sun: "M12 17a5 5 0 100-10 5 5 0 000 10zM12 2v2M12 20v2M4 12H2M22 12h-2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19",
  user: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 21a8 8 0 0116 0",
  folder: "M3 6h6l2 2h9v10a1 1 0 01-1 1H4a1 1 0 01-1-1z",
  file: "M6 2h7l5 5v15H6zM13 2v6h6",
  download: "M12 3v12M7 10l5 5 5-5M4 21h16",
};

export function Icon({ name, size = 18, className = "" }: { name: keyof typeof PATHS | string; size?: number; className?: string }) {
  const d = PATHS[name] ?? PATHS.dashboard;
  return (
    <svg className={className} width={size} height={size} viewBox="0 0 24 24" fill="none"
      stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"
      aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

/* ------------------------------------------------------------------ */
/* Toast                                                               */
/* ------------------------------------------------------------------ */
type Toast = { id: number; kind: "ok" | "err" | "info"; text: string };
const ToastCtx = createContext<{ push: (kind: Toast["kind"], text: string) => void }>({ push: () => {} });

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((kind: Toast["kind"], text: string) => {
    const id = Date.now() + Math.random();
    setItems((prev) => [...prev, { id, kind, text }]);
    setTimeout(() => setItems((prev) => prev.filter((t) => t.id !== id)), 4200);
  }, []);
  const value = useMemo(() => ({ push }), [push]);
  return (
    <ToastCtx.Provider value={value}>
      {children}
      <div className="toasts">
        {items.map((t) => (
          <div key={t.id} className={`toast ${t.kind}`}>
            <Icon name={t.kind === "ok" ? "check" : t.kind === "err" ? "x" : "bolt"} size={16} />
            <span>{t.text}</span>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast() {
  return useContext(ToastCtx);
}

/* ------------------------------------------------------------------ */
/* 基础组件                                                             */
/* ------------------------------------------------------------------ */
export function StatusPill({ status }: { status: string }) {
  const map: Record<string, string> = {
    running: "运行中", paused: "已暂停", done: "已完成", failed: "失败",
    stopped: "已停止", queued: "排队中", awaiting_approval: "待审批",
  };
  return (
    <span className={`pill ${status}`}>
      <i className="dot" />
      {map[status] ?? status}
    </span>
  );
}

/** Human labels for workflow states — never show raw "running/open" in the UI. */
export const INTENT_STATE_LABEL: Record<string, string> = {
  running: "执行中", open: "排队中", active: "执行中", paused: "已暂停",
  blocked: "受阻", done: "已完成", completed: "已完成", cancelled: "已取消",
  expired: "已过期", failed: "失败", stale: "已过期",
};
export const TASK_STATUS_LABEL: Record<string, string> = {
  running: "进行中", queued: "排队中", paused: "已暂停", done: "已完成",
  failed: "失败", stopped: "已停止", awaiting_approval: "待审批",
};
export const PHASE_LABEL: Record<string, string> = {
  recon: "侦察", enumeration: "枚举", exploit: "验证利用", verify: "验证",
  verification: "验证", wrapup: "收口", report: "报告",
};

export function Card({ children, className = "", title, extra }: {
  children: ReactNode; className?: string; title?: ReactNode; extra?: ReactNode;
}) {
  return (
    <section className={`card ${className}`}>
      {(title || extra) && (
        <header className="card-head">
          <div className="card-title">{title}</div>
          <div>{extra}</div>
        </header>
      )}
      {children}
    </section>
  );
}

export function Empty({ icon = "search", title, hint, action }: {
  icon?: string; title: string; hint?: string; action?: ReactNode;
}) {
  return (
    <div className="empty">
      <div className="empty-icon"><Icon name={icon} size={22} /></div>
      <div className="empty-title">{title}</div>
      {hint && <div className="empty-hint">{hint}</div>}
      {action && <div className="u-margin-top-12px" >{action}</div>}
    </div>
  );
}

export function Sparkline({ values, height = 34 }: { values: number[]; height?: number }) {
  const w = 120;
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => `${(i / Math.max(1, values.length - 1)) * w},${height - (v / max) * (height - 4) - 2}`);
  return (
    <svg className="spark u-display-block u-width-100" viewBox={`0 0 ${w} ${height}`} preserveAspectRatio="none"
         style={{ height }}>
      <polyline points={pts.join(" ")} fill="none" stroke="currentColor" strokeWidth="2" />
    </svg>
  );
}

export function Copyable({ text, children }: { text: string; children?: ReactNode }) {
  const { push } = useToast();
  return (
    <button className="link" title="点击复制" onClick={() => {
      navigator.clipboard?.writeText(text).then(() => push("ok", "已复制"), () => push("err", "复制失败"));
    }}>
      {children ?? <span className="mono">{text}</span>}
    </button>
  );
}

export function useInterval(fn: () => void, ms: number, deps: unknown[] = []) {
  useEffect(() => {
    const t = setInterval(fn, ms);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
}

/**
 * Parse a backend timestamp into epoch milliseconds.
 *
 * SQLite's `datetime('now')` writes `YYYY-MM-DD HH:MM:SS` (UTC, no zone), while
 * other rows use ISO-8601 with an explicit offset.  JavaScript treats the
 * former as local time, which made a finding created 15 minutes ago look like
 * "8 hours ago" in UTC+8.  Naive timestamps are explicitly treated as UTC.
 */
export function parseTime(value?: string | number | null): number {
  if (value === null || value === undefined || value === "") return NaN;
  if (typeof value === "number") return Number.isFinite(value) ? (value < 1e12 ? value * 1000 : value) : NaN;
  let s = String(value).trim();
  if (!s) return NaN;
  if (/^\d{10}$/.test(s)) return Number(s) * 1000;
  if (/^\d{13}$/.test(s)) return Number(s);
  // SQLite datetime('now') / Python naive ISO: no timezone -> UTC.
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) s += "T00:00:00Z";
  else if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?$/.test(s)) {
    s = s.replace(" ", "T") + "Z";
  } else if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{2}:?\d{2}$/.test(s)) {
    s = s.replace(" ", "T");
  }
  const t = Date.parse(s);
  return Number.isNaN(t) ? NaN : t;
}

export function absTime(value?: string | number | null): string {
  const t = parseTime(value);
  if (Number.isNaN(t)) return value === null || value === undefined ? "-" : String(value).slice(0, 19).replace("T", " ");
  return new Date(t).toLocaleString("zh-CN", { hour12: false });
}

export function relTime(iso?: string | number | null): string {
  if (iso === null || iso === undefined || iso === "") return "-";
  const t = parseTime(iso);
  if (Number.isNaN(t)) return String(iso).slice(0, 19).replace("T", " ");
  const diff = Math.max(0, Date.now() - t) / 1000;
  if (diff < 60) return `${Math.floor(diff)} 秒前`;
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}

/** 数值格式化：万/百万级别用 k / M 缩写（token、字节这类大数专用）。 */
export function fmtCount(n: number | undefined | null): string {
  const v = Number(n ?? 0);
  if (!isFinite(v)) return "0";
  if (v >= 1_000_000_000) return (v / 1_000_000_000).toFixed(1).replace(/\.0$/, "") + "B";
  if (v >= 1_000_000) return (v / 1_000_000).toFixed(1).replace(/\.0$/, "") + "M";
  if (v >= 999_500) return (v / 1_000).toFixed(0) + "k";   // 避免 999999 → "1000k"
  if (v >= 10_000) return (v / 1_000).toFixed(1).replace(/\.0$/, "") + "k";
  return v.toLocaleString("zh-CN");
}

/** 表单一行：label 固定宽、控件伸展、可选提示 */
export function Field({ label, hint, children, wide }: {
  label: string; hint?: string; children: ReactNode; wide?: boolean;
}) {
  return (
    <div className={`field ${wide ? "field-wide" : ""}`}>
      <label className="field-label">{label}</label>
      <div className="field-control">{children}</div>
      {hint ? <div className="field-hint">{hint}</div> : null}
    </div>
  );
}

/** 详情键值行：左标签固定宽、右值可换行 —— 所有详情页统一用它对齐 */
export function KV({ items }: { items: { k: string; v: ReactNode }[] }) {
  return (
    <div className="kv2">
      {items.map((it, i) => (
        <div className="kv2-row" key={`${it.k}-${i}`}>
          <div className="kv2-k">{it.k}</div>
          <div className="kv2-v">{it.v === "" || it.v == null ? <span className="muted">—</span> : it.v}</div>
        </div>
      ))}
    </div>
  );
}

/** 开关 */
export function Toggle({ on, onChange, label }: { on: boolean; onChange: (v: boolean) => void; label?: string }) {
  return (
    <button type="button" className={`toggle ${on ? "on" : ""}`} onClick={() => onChange(!on)}
            aria-pressed={on}>
      <span className="toggle-dot" />
      {label ? <span className="toggle-label">{label}</span> : null}
    </button>
  );
}

/** 关键内容高亮：CVE / URL / 危险命令 / 状态码，扫一眼就能定位。 */
const MARK_RULES: { re: RegExp; cls: string; title: string }[] = [
  { re: /CVE-\d{4}-\d{4,7}/gi, cls: "mk-cve", title: "CVE" },
  { re: /https?:\/\/[^\s"'<>)]{4,120}/gi, cls: "mk-url", title: "URL" },
  { re: /\b(?:shell|bash|nc|curl|wget)\b[^\n]{0,60}/gi, cls: "mk-cmd", title: "命令" },
  { re: /\b(?:401|403|404|500|502|503)\b/g, cls: "mk-code", title: "HTTP 状态码" },
];

export function Mark({ text, raw }: { text: string; raw?: boolean }) {
  if (raw || !text) return <>{text}</>;
  const rules = MARK_RULES;
  let parts: (string | ReactNode)[] = [text];
  rules.forEach((r, ri) => {
    const next: (string | ReactNode)[] = [];
    parts.forEach((p, pi) => {
      if (typeof p !== "string") { next.push(p); return; }
      const segs: (string | ReactNode)[] = [];
      let last = 0;
      const re = new RegExp(r.re.source, r.re.flags.includes("g") ? r.re.flags : r.re.flags + "g");
      let m: RegExpExecArray | null;
      while ((m = re.exec(p)) !== null) {
        if (m.index > last) segs.push(p.slice(last, m.index));
        segs.push(
          <mark key={`${ri}-${pi}-${m.index}`} className={`mk ${r.cls}`} title={r.title}>
            {m[0]}
          </mark>,
        );
        last = m.index + m[0].length;
        if (m.index === re.lastIndex) re.lastIndex++;
      }
      if (last < p.length) segs.push(p.slice(last));
      next.push(...segs);
    });
    parts = next;
  });
  return <>{parts}</>;
}

/* ------------------------------------------------------------------ */
/* D74 页面/布局共享原语                                               */
/* ------------------------------------------------------------------ */
export function PageHeader({ title, subtitle, meta, actions, className = "" }: {
  title: ReactNode;
  subtitle?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <header className={`page-head ${className}`}>
      <div className="page-head-main">
        <div className="page-head-title"><h1>{title}</h1>{meta}</div>
        {subtitle ? <div className="sub">{subtitle}</div> : null}
      </div>
      {actions ? <div className="page-head-actions">{actions}</div> : null}
    </header>
  );
}

export function StatGrid({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`stat-grid ${className}`}>{children}</div>;
}

export function Stat({ label, value, hint, icon, accent, tone, className = "" }: {
  label: ReactNode;
  value: ReactNode;
  hint?: ReactNode;
  icon?: string;
  accent?: boolean;
  tone?: "ok" | "warn" | "bad" | "brand" | "accent";
  className?: string;
}) {
  return (
    <div className={`card stat ${accent ? "accent" : ""} ${tone ? `tone-${tone}` : ""} ${className}`}>
      <div className="k">{icon ? <Icon name={icon} size={15} /> : null}{label}</div>
      <div className="v num">{value}</div>
      {hint ? <div className="d">{hint}</div> : null}
    </div>
  );
}

export function TableWrap({ children, label, className = "" }: {
  children: ReactNode;
  label?: string;
  className?: string;
}) {
  return (
    <div className={`table-wrap ${className}`} role={label ? "region" : undefined}
         aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}

export function Notice({ tone = "error", icon, children }: {
  tone?: "error" | "info" | "success" | "warn";
  icon?: string;
  children: ReactNode;
}) {
  const cls = tone === "error" ? "banner" : tone === "info" ? "banner info"
    : tone === "success" ? "banner ok" : "banner warn";
  const ic = icon ?? (tone === "error" ? "x" : tone === "success" ? "check" : "bolt");
  return (
    <div className={cls} role={tone === "error" ? "alert" : "status"}>
      <Icon name={ic} size={15} /> <span>{children}</span>
    </div>
  );
}

const SEVERITY_TONES: Record<string, string> = {
  critical: "critical", high: "high", medium: "medium", low: "low", info: "info",
};

export function severityTone(severity: unknown): string {
  return SEVERITY_TONES[String(severity ?? "").trim().toLowerCase()] || "info";
}

/** One theme-aware severity chip; replaces per-component hard-coded palettes. */
export function SeverityBadge({ severity, children, className = "" }: {
  severity?: string;
  children?: ReactNode;
  className?: string;
}) {
  const tone = severityTone(severity);
  return (
    <span className={`sev sev-${tone} ${className}`}>
      {children ?? String(severity ?? "").toUpperCase()}
    </span>
  );
}

export type TabItem = { key: string; label: ReactNode; badge?: ReactNode; title?: string };

/** Accessible tab strip (buttons + arrow key navigation). */
export function Tabs({ items, value, onChange, ariaLabel, idBase, withPanels = false, className = "" }: {
  items: TabItem[];
  value: string;
  onChange: (key: string) => void;
  ariaLabel: string;
  idBase?: string;
  /** 仅当页面同时渲染了 id=`${idBase}-panel-${key}` 的 tabpanel 时开启；只给当前页签挂 aria-controls，避免悬空引用。 */
  withPanels?: boolean;
  className?: string;
}) {
  const autoId = useId();
  const base = idBase || autoId;
  const onKeyDown = (e: import("react").KeyboardEvent<HTMLButtonElement>, index: number) => {
    const keys = ["ArrowRight", "ArrowLeft", "Home", "End"];
    if (!keys.includes(e.key)) return;
    e.preventDefault();
    let next = index;
    if (e.key === "ArrowRight") next = (index + 1) % items.length;
    if (e.key === "ArrowLeft") next = (index - 1 + items.length) % items.length;
    if (e.key === "Home") next = 0;
    if (e.key === "End") next = items.length - 1;
    onChange(items[next].key);
    const buttons = e.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>('[role="tab"]');
    buttons?.[next]?.focus();
  };
  return (
    <div className={`tabs ${className}`} role="tablist" aria-label={ariaLabel}>
      {items.map((it, i) => {
        const selected = it.key === value;
        return (
          <button key={it.key} type="button" role="tab" id={`${base}-tab-${it.key}`}
                  aria-selected={selected} aria-controls={withPanels && selected ? `${base}-panel-${it.key}` : undefined}
                  tabIndex={selected ? 0 : -1} className={`tab ${selected ? "active" : ""}`}
                  onClick={() => onChange(it.key)} onKeyDown={(e) => onKeyDown(e, i)}
                  title={it.title}>
            {it.label}{it.badge}
          </button>
        );
      })}
    </div>
  );
}

export function ConfirmDialog({ open, title, children, confirmLabel = "确认", cancelLabel = "取消",
  danger = true, busy = false, onConfirm, onCancel }: {
  open: boolean;
  title: string;
  children?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}) {
  const titleId = useId();
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape" && !busy) onCancel(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, busy, onCancel]);
  if (!open) return null;
  return (
    <div className="dialog-mask" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onCancel(); }}>
      <div className="dialog" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <h3 className="dialog-title" id={titleId}>{title}</h3>
        {children ? <div className="dialog-body">{children}</div> : null}
        <div className="dialog-actions">
          <button type="button" className="ghost" onClick={onCancel} disabled={busy} autoFocus>{cancelLabel}</button>
          <button type="button" className={danger ? "danger" : "primary"} onClick={() => void onConfirm()} disabled={busy}>
            {busy ? "处理中…" : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export type ConfirmOptions = {
  title: string;
  body?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
};

/** Promise-free confirmation dialog helper: `const {ask, dialog} = useConfirm()`. */
export function useConfirm() {
  const [opts, setOpts] = useState<ConfirmOptions | null>(null);
  const [busy, setBusy] = useState(false);
  const ask = useCallback((o: ConfirmOptions) => setOpts(o), []);
  const close = useCallback(() => { if (!busy) setOpts(null); }, [busy]);
  const confirm = useCallback(async () => {
    if (!opts) return;
    setBusy(true);
    try {
      await opts.onConfirm();
    } catch {
      /* callers surface their own error toast */
    } finally {
      setBusy(false);
      setOpts(null);
    }
  }, [opts]);
  const dialog = (
    <ConfirmDialog open={!!opts} title={opts?.title || ""} confirmLabel={opts?.confirmLabel}
                   cancelLabel={opts?.cancelLabel} danger={opts?.danger !== false}
                   busy={busy} onConfirm={confirm} onCancel={close}>
      {opts?.body}
    </ConfirmDialog>
  );
  return { ask, dialog, busy };
}

export function CodeBlock({ code, copyable = true, className = "" }: {
  code: string;
  copyable?: boolean;
  className?: string;
}) {
  const { push } = useToast();
  const copy = () => {
    if (!navigator.clipboard) { push("err", "当前环境不支持复制"); return; }
    navigator.clipboard.writeText(code).then(
      () => push("ok", "已复制"),
      () => push("err", "复制失败"),
    );
  };
  return (
    <div className={`code-wrap ${className}`}>
      {copyable ? (
        <button type="button" className="code-copy" onClick={copy}>
          <Icon name="file" size={12} /> 复制
        </button>
      ) : null}
      <pre className="code-block">{code}</pre>
    </div>
  );
}

export function PageState({ icon = "bug", title, message, actions }: {
  icon?: string;
  title: string;
  message?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="page-state">
      <div className="empty-icon"><Icon name={icon} size={22} /></div>
      <div className="page-state-title">{title}</div>
      {message ? <div className="page-state-msg">{message}</div> : null}
      {actions ? <div className="page-state-actions">{actions}</div> : null}
    </div>
  );
}
