"use client";

import { useEffect, useRef } from "react";
import { Icon } from "@/components/ui";
import type { ChangeItem } from "./settings-draft";

export interface ConfirmDialogData {
  title: string;
  /** 说明这次操作会发生什么。 */
  description?: string;
  /** 逐项 old → new（密钥只显示“已配置（隐藏）”，不显示真值）。 */
  changes: ChangeItem[];
  /** 额外风险提示（如 reset 会删除 .env 行）。 */
  note?: string;
  confirmLabel: string;
  danger?: boolean;
}

/**
 * 统一的二次确认弹窗：危险字段保存 / 按组恢复默认 / 清除已配置密钥都用它。
 * 默认焦点落在“取消”上，避免回车误触危险操作；Esc / 点遮罩可取消。
 */
export function SettingsConfirmDialog({ data, busy = false, onCancel, onConfirm }: {
  data: ConfirmDialogData | null;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const open = data !== null;
  const cancelRef = useRef<HTMLButtonElement | null>(null);
  const onCancelRef = useRef(onCancel);
  useEffect(() => { onCancelRef.current = onCancel; }, [onCancel]);

  useEffect(() => {
    if (!open) return;
    const prev = typeof document !== "undefined" ? (document.activeElement as HTMLElement | null) : null;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onCancelRef.current();
      }
    };
    document.addEventListener("keydown", onKey);
    const timer = window.setTimeout(() => cancelRef.current?.focus(), 0);
    return () => {
      document.removeEventListener("keydown", onKey);
      window.clearTimeout(timer);
      try { prev?.focus?.(); } catch { /* 元素已卸载时忽略 */ }
    };
  }, [open]);

  if (!data) return null;
  return (
    <div
      style={{
        position: "fixed", inset: 0, zIndex: 500, padding: 18,
        background: "rgba(8, 18, 34, 0.46)",
        display: "flex", alignItems: "center", justifyContent: "center",
      }}
      onClick={() => { if (!busy) onCancel(); }}
    >
      <div
        className="card"
        role="dialog"
        aria-modal="true"
        aria-label={data.title}
        style={{
          width: "min(620px, 96vw)", maxHeight: "84vh", overflowY: "auto",
          padding: 18, boxShadow: "0 24px 60px rgba(8, 18, 34, .32)", cursor: "default",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
          <div style={{ minWidth: 0 }}>
            <div className="row" style={{ gap: 7, alignItems: "center" }}>
              {data.danger ? <span style={{ color: "var(--bad)", display: "inline-flex" }}><Icon name="shield" size={16} /></span> : null}
              <span style={{ fontSize: 15, fontWeight: 650 }}>{data.title}</span>
            </div>
            {data.description ? (
              <div className="muted" style={{ fontSize: 12, marginTop: 6, lineHeight: 1.65, whiteSpace: "pre-wrap" }}>
                {data.description}
              </div>
            ) : null}
          </div>
          <button type="button" className="ghost icon" onClick={onCancel} disabled={busy} aria-label="关闭" title="关闭">
            <Icon name="x" size={14} />
          </button>
        </div>

        {data.changes.length > 0 ? (
          <div style={{ display: "grid", gap: 8, marginTop: 12 }}>
            {data.changes.map((c, i) => (
              <div key={`${c.key}-${i}`} style={{
                border: "1px solid var(--line)", borderRadius: 9,
                padding: "9px 10px", background: "var(--surface-2)",
              }}>
                <div className="row wrap" style={{ gap: 6, alignItems: "center" }}>
                  <span style={{ fontSize: 13, fontWeight: 550 }}>{c.label}</span>
                  <span className="mono muted" style={{ fontSize: 11 }}>{c.key}</span>
                </div>
                <div className="row wrap" style={{ gap: "4px 8px", marginTop: 6, alignItems: "flex-start", fontSize: 12 }}>
                  <span className="mono" style={{ color: "var(--text-2)", wordBreak: "break-all", whiteSpace: "pre-wrap" }}>
                    {c.oldText}
                  </span>
                  <span className="muted" aria-hidden="true">→</span>
                  <span
                    className="mono"
                    style={{
                      color: data.danger ? "var(--bad)" : "var(--accent)",
                      fontWeight: 600, wordBreak: "break-all", whiteSpace: "pre-wrap",
                    }}
                  >
                    {c.newText}
                  </span>
                </div>
              </div>
            ))}
          </div>
        ) : null}

        {data.note ? (
          <div style={{
            marginTop: 10, padding: "8px 10px", borderRadius: 8,
            border: "1px solid var(--line)", background: "var(--warn-soft)",
            color: "var(--text-2)", fontSize: 11.5, lineHeight: 1.65,
          }}>
            {data.note}
          </div>
        ) : null}

        <div className="row" style={{ justifyContent: "flex-end", gap: 8, marginTop: 14 }}>
          <button type="button" ref={cancelRef} className="ghost" onClick={onCancel} disabled={busy}>
            取消
          </button>
          <button
            type="button"
            className={data.danger ? "danger" : "primary"}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? "处理中…" : data.confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
