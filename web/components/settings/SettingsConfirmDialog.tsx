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
    <div className="u-position-fixed u-inset-0px u-z-index-500 u-padding-18px u-background-rgba-8-18-34-0-46 flex items-center justify-center"

      onClick={() => { if (!busy) onCancel(); }}
    >
      <div
        className="card u-width-min-620px-96vw u-max-height-84vh u-overflow-y-auto u-padding-18px u-box-shadow-0-24px-60px-rgba-8-18-34-32 u-cursor-default"
        role="dialog"
        aria-modal="true"
        aria-label={data.title}

        onClick={(e) => e.stopPropagation()}
      >
        <div className="row justify-between items-start u-gap-12px" >
          <div className="u-min-width-0px" >
            <div className="row u-gap-7px items-center" >
              {data.danger ? <span className="text-bad inline-flex" ><Icon name="shield" size={16} /></span> : null}
              <span className="text-lg fw-650" >{data.title}</span>
            </div>
            {data.description ? (
              <div className="muted text-sm u-margin-top-6px u-line-height-1-65 pre-wrap" >
                {data.description}
              </div>
            ) : null}
          </div>
          <button type="button" className="ghost icon" onClick={onCancel} disabled={busy} aria-label="关闭" title="关闭">
            <Icon name="x" size={14} />
          </button>
        </div>

        {data.changes.length > 0 ? (
          <div className="u-display-grid u-gap-8px u-margin-top-12px" >
            {data.changes.map((c, i) => (
              <div className="u-border-1px-solid-var-line u-border-radius-9px u-padding-9px-10px u-background-var-surface-2" key={`${c.key}-${i}`} >
                <div className="row wrap u-gap-6px items-center" >
                  <span className="text-base u-font-weight-550" >{c.label}</span>
                  <span className="mono muted text-xs" >{c.key}</span>
                </div>
                <div className="row wrap u-gap-4px-8px u-margin-top-6px items-start text-sm" >
                  <span className="mono text-dim u-word-break-break-all pre-wrap" >
                    {c.oldText}
                  </span>
                  <span className="muted" aria-hidden="true">→</span>
                  <span
                    className="mono fw-600 u-word-break-break-all pre-wrap"
                    style={{ color: data.danger ? "var(--bad)" : "var(--accent)" }}
                  >
                    {c.newText}
                  </span>
                </div>
              </div>
            ))}
          </div>
        ) : null}

        {data.note ? (
          <div className="u-margin-top-10px u-padding-8px-10px u-border-radius-8px u-border-1px-solid-var-line u-background-var-warn-soft text-dim text-sm u-line-height-1-65" >
            {data.note}
          </div>
        ) : null}

        <div className="row justify-end u-gap-8px u-margin-top-14px" >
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
