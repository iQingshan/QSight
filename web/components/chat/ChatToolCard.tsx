"use client";
/**
 * ChatToolCard：展示一次工具调用的工具名、参数摘要、状态、耗时与可折叠结果预览。
 * 兼容旧消息（只有 tool_calls）——其 tool_events 由 normalizeMessage 合成。
 */
import { useId, useState, type CSSProperties } from "react";
import { Icon } from "@/components/ui";
import type { ChatCitation, ChatToolEvent } from "@/lib/chat-types";
import CitationChip from "./CitationChip";

export interface ChatToolCardProps {
  event: ChatToolEvent;
  onCitation?: (citation: ChatCitation) => void;
  defaultOpen?: boolean;
}

export interface ToolStatusMeta {
  label: string;
  chipClass: string;
  icon: string;
  color?: string;
}

/** 工具状态 → 中文标签 / chip 样式 / 图标。未知状态按原样展示。 */
export function toolStatusMeta(status: string | undefined | null): ToolStatusMeta {
  const s = String(status || "").toLowerCase();
  switch (s) {
    case "ok":
    case "done":
    case "success":
    case "completed":
      return { label: "完成", chipClass: "chip chip-ok", icon: "check" };
    case "error":
    case "failed":
    case "fail":
      return { label: "失败", chipClass: "chip bad", icon: "x" };
    case "denied":
    case "rejected":
    case "forbidden":
      return { label: "被拒绝", chipClass: "chip chip-warn", icon: "lock" };
    case "pending_confirmation":
    case "awaiting_confirmation":
      return { label: "待确认", chipClass: "chip chip-warn", icon: "clock" };
    case "timeout":
    case "timed_out":
      return { label: "超时", chipClass: "chip chip-warn", icon: "clock" };
    case "stopped":
    case "cancelled":
    case "canceled":
      return { label: "已停止", chipClass: "chip chip-warn", icon: "stop" };
    case "running":
    case "pending":
    case "started":
    case "streaming":
      return { label: "执行中…", chipClass: "chip", icon: "refresh", color: "var(--accent)" };
    default:
      return { label: status || "未知", chipClass: "chip", icon: "bolt" };
  }
}

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return s.slice(0, Math.max(0, max - 1)) + "…";
}

function shortValue(v: unknown): string {
  try {
    if (typeof v === "string") {
      const s = v.replace(/\s+/g, " ");
      return s.length > 36 ? JSON.stringify(s.slice(0, 36) + "…") : JSON.stringify(s);
    }
    if (v === null || v === undefined) return String(v);
    if (Array.isArray(v)) {
      const s = JSON.stringify(v);
      return s.length > 44 ? s.slice(0, 42) + "…]" : s;
    }
    if (typeof v === "object") {
      const s = JSON.stringify(v);
      return s.length > 44 ? s.slice(0, 42) + "…}" : s;
    }
    return String(v);
  } catch {
    return String(v);
  }
}

/** 参数摘要（单行、限长）。 */
export function summarizeArgs(args: unknown, maxLength = 110): string {
  if (args === undefined || args === null) return "";
  if (typeof args === "string") return truncate(args.replace(/\s+/g, " ").trim(), maxLength);
  if (typeof args !== "object") return truncate(String(args), maxLength);
  let entries: [string, unknown][];
  try {
    entries = Object.entries(args as Record<string, unknown>);
  } catch {
    return "";
  }
  if (!entries.length) return "{}";
  return truncate(
    entries
      .slice(0, 8)
      .map(([k, v]) => `${k}=${shortValue(v)}`)
      .join(", "),
    maxLength,
  );
}

/** 完整参数文本（多行 JSON / 原文）。 */
export function formatArgs(args: unknown): string {
  if (args === undefined || args === null) return "（无参数）";
  if (typeof args === "string") return args;
  try {
    return JSON.stringify(args, null, 2);
  } catch {
    return String(args);
  }
}

function formatMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 10000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.round(ms / 1000)} s`;
}

const PRE_STYLE: CSSProperties = {
  margin: 0,
  padding: "8px 9px",
  borderRadius: 8,
  border: "1px solid var(--line)",
  background: "var(--surface)",
  fontFamily: "var(--mono)",
  fontSize: 11.5,
  lineHeight: 1.5,
  whiteSpace: "pre-wrap",
  overflowWrap: "anywhere",
  maxHeight: 220,
  overflowY: "auto",
};

export default function ChatToolCard({ event, onCitation, defaultOpen = false }: ChatToolCardProps) {
  const [open, setOpen] = useState(defaultOpen);
  const panelId = useId();
  const meta = toolStatusMeta(event.status);
  const summary = summarizeArgs(event.args);
  const running = /^(running|pending|started|streaming)$/i.test(String(event.status || ""));
  const ms = typeof event.ms === "number" && Number.isFinite(event.ms) ? formatMs(event.ms) : "";
  const refs = event.refs && event.refs.length ? event.refs : null;

  return (
    <div
      data-tool-card={event.call_id || undefined}
      style={{
        border: "1px solid var(--line)",
        borderRadius: 10,
        background: "var(--surface)",
        overflow: "hidden",
        fontSize: 12,
        minWidth: 0,
      }}
    >
      <button
        type="button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((v) => !v)}
        title="展开 / 收起工具详情"
        style={{
          display: "flex",
          alignItems: "center",
          gap: 7,
          width: "100%",
          padding: "6px 9px",
          background: "transparent",
          border: "none",
          borderRadius: 0,
          boxShadow: "none",
          height: "auto",
          textAlign: "left",
          justifyContent: "flex-start",
          color: "var(--text)",
          flexWrap: "nowrap",
        }}
      >
        <span style={{ display: "inline-flex", color: meta.color || "var(--muted)", flexShrink: 0 }}>
          <Icon name={meta.icon} size={13} />
        </span>
        <span className="mono" style={{ fontWeight: 600, fontSize: 11.5, flexShrink: 0, maxWidth: 170, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {event.tool || "tool"}
        </span>
        <span className={meta.chipClass} style={{ fontSize: 10.5, padding: "1px 7px", flexShrink: 0, ...(meta.color ? { color: meta.color } : {}) }}>
          {meta.label}
        </span>
        {ms ? (
          <span className="muted" style={{ fontSize: 10.5, fontVariantNumeric: "tabular-nums", flexShrink: 0 }}>
            {ms}
          </span>
        ) : null}
        <span
          className="muted"
          style={{
            flex: 1,
            minWidth: 0,
            fontFamily: "var(--mono)",
            fontSize: 10.5,
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
          title={summary || "（无参数）"}
        >
          {summary || "（无参数）"}
        </span>
        <span className={open ? "fd-chev-open" : ""} style={{ flexShrink: 0, display: "inline-flex", color: "var(--muted)" }}>
          <Icon name="chevron" size={12} />
        </span>
      </button>
      {open ? (
        <div
          id={panelId}
          style={{
            borderTop: "1px solid var(--line)",
            padding: "8px 9px",
            display: "grid",
            gap: 8,
            background: "var(--surface-2)",
            minWidth: 0,
          }}
        >
          <div style={{ display: "grid", gap: 3, minWidth: 0 }}>
            <div className="muted" style={{ fontSize: 10.5, fontWeight: 600, letterSpacing: "0.02em" }}>
              参数
            </div>
            <pre style={PRE_STYLE}>{formatArgs(event.args)}</pre>
          </div>
          <div style={{ display: "grid", gap: 3, minWidth: 0 }}>
            <div className="muted" style={{ fontSize: 10.5, fontWeight: 600, letterSpacing: "0.02em" }}>
              结果预览
            </div>
            {event.result_excerpt ? (
              <pre style={PRE_STYLE}>{event.result_excerpt}</pre>
            ) : (
              <div className="muted" style={{ fontSize: 11.5 }}>
                {running ? "（尚未返回结果）" : "（无结果预览）"}
              </div>
            )}
          </div>
          {refs ? (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 5, alignItems: "center" }}>
              <span className="muted" style={{ fontSize: 10.5, fontWeight: 600 }}>
                引用
              </span>
              {refs.map((c, i) => (
                <CitationChip key={`${c.kind}-${c.ref}-${i}`} citation={c} onCitation={onCitation} />
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
