"use client";
/**
 * ChatComposer：自动增高 textarea；Enter 发送 / Shift+Enter 换行（兼容中文输入法组合态）；
 * busy 时把发送按钮切换为“停止”；草稿由父组件的 useDraft 保留；notice 用于发送失败后的草稿恢复提示。
 */
import { useCallback, useEffect, useRef, type CSSProperties, type ReactNode } from "react";
import { Icon } from "@/components/ui";

export interface ChatComposerProps {
  value: string;
  onChange: (value: string) => void;
  /** 以输入框当前内容发送（不传参数，便于与快捷 prompt 区分）。 */
  onSend: (text?: string) => void | Promise<void>;
  busy?: boolean;
  stopping?: boolean;
  onStop?: () => void | Promise<void>;
  disabled?: boolean;
  placeholder?: string;
  hint?: ReactNode;
  /** 错误恢复 / 模式提示等（显示在输入框上方）。 */
  notice?: ReactNode;
  minHeight?: number;
  maxHeight?: number;
  autoFocus?: boolean;
  ariaLabel?: string;
}

export default function ChatComposer({
  value,
  onChange,
  onSend,
  busy = false,
  stopping = false,
  onStop,
  disabled = false,
  placeholder = "说需求，或贴一个 URL…（Enter 发送，Shift+Enter 换行）",
  hint,
  notice,
  minHeight = 44,
  maxHeight = 160,
  autoFocus = false,
  ariaLabel = "对话输入框",
}: ChatComposerProps) {
  const taRef = useRef<HTMLTextAreaElement | null>(null);
  const composingRef = useRef(false);
  const minH = Math.max(28, minHeight);
  const maxH = Math.max(minH, maxHeight);

  // 自动增高（受控 value 变化 / 草稿恢复后都会重新计算）。
  useEffect(() => {
    const el = taRef.current;
    if (!el) return;
    el.style.height = "auto";
    const next = Math.min(maxH, Math.max(minH, el.scrollHeight || minH));
    el.style.height = `${next}px`;
    el.style.overflowY = (el.scrollHeight || 0) > maxH ? "auto" : "hidden";
  }, [value, minH, maxH]);

  useEffect(() => {
    if (autoFocus) taRef.current?.focus();
  }, [autoFocus]);

  const submit = useCallback(() => {
    if (busy || disabled) return;
    if (!value.trim()) return;
    void onSend();
  }, [busy, disabled, value, onSend]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key !== "Enter" || e.shiftKey) return;
    // 中文/日文输入法组合态的 Enter 用于选词，不能当发送。
    if (e.nativeEvent.isComposing || composingRef.current || e.nativeEvent.keyCode === 229) return;
    e.preventDefault();
    submit();
  };

  const stop = useCallback(() => {
    if (stopping || !onStop) return;
    void onStop();
  }, [stopping, onStop]);

  return (
    <div style={{ display: "grid", gap: 6, minWidth: 0 }}>
      {notice ? (
        <div
          role="status"
          style={{
            fontSize: 11.5,
            lineHeight: 1.55,
            color: "var(--warn)",
            display: "flex",
            alignItems: "flex-start",
            gap: 5,
            overflowWrap: "anywhere",
          }}
        >
          <span style={{ marginTop: 1, display: "inline-flex", flexShrink: 0 }}>
            <Icon name="bolt" size={12} />
          </span>
          <span>{notice}</span>
        </div>
      ) : null}
      <div className="composer" style={{ alignItems: "flex-end", gap: 8, paddingTop: 10 }}>
        <textarea
          ref={taRef}
          rows={1}
          value={value}
          aria-label={ariaLabel}
          placeholder={placeholder}
          disabled={disabled}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={handleKeyDown}
          onCompositionStart={() => {
            composingRef.current = true;
          }}
          onCompositionEnd={() => {
            composingRef.current = false;
          }}
          style={{
            flex: 1,
            minWidth: 0,
            width: "auto",
            resize: "none",
            minHeight: minH,
            maxHeight: maxH,
            height: minH,
            lineHeight: 1.55,
            padding: "10px 11px",
            overflowY: "hidden",
            boxSizing: "border-box",
          }}
        />
        {busy ? (
          <button
            type="button"
            className="danger"
            onClick={stop}
            disabled={stopping || !onStop}
            title="停止生成"
            aria-label="停止生成"
            style={{ alignSelf: "flex-end", minWidth: 86, height: 40, padding: "0 12px", flexShrink: 0 }}
          >
            <Icon name="stop" size={13} /> {stopping ? "停止中…" : "停止"}
          </button>
        ) : (
          <button
            type="button"
            className="primary"
            onClick={submit}
            disabled={disabled || !value.trim()}
            title="发送（Enter）"
            aria-label="发送"
            style={{ alignSelf: "flex-end", minWidth: 86, height: 40, padding: "0 12px", flexShrink: 0 }}
          >
            <Icon name="arrow" size={15} /> 发送
          </button>
        )}
      </div>
      <div
        className="muted"
        style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap", fontSize: 11, lineHeight: 1.5 }}
      >
        <span>{hint ?? "Enter 发送 · Shift+Enter 换行"}</span>
        <span style={{ opacity: 0.85 }}>草稿自动保留</span>
      </div>
    </div>
  );
}

/** 供外部内联样式复用（避免重复对象）。 */
export const composerButtonStyle: CSSProperties = {
  alignSelf: "flex-end",
  minWidth: 86,
  height: 40,
  padding: "0 12px",
  flexShrink: 0,
};
