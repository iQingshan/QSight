"use client";
/**
 * ChatThread：消息列表（用户/assistant 气泡 + 工具卡片 + 引用 chips + Markdown + 流式游标
 * + 停止/错误提示 + 重新生成/重试 + 智能自动滚动）。
 *
 * 自动滚动策略：用户接近底部（<=80px）时才跟随新内容；否则保持位置并显示“回到底部”。
 * 发送新消息 / 切换会话时强制回到底部。
 */
import { useCallback, useEffect, useRef, useState, type CSSProperties, type ReactNode, type UIEvent } from "react";
import { Icon, absTime, relTime } from "@/components/ui";
import type { ChatCitation, ChatMessage } from "@/lib/chat-types";
import ChatMarkdown from "./ChatMarkdown";
import ChatToolCard from "./ChatToolCard";
import CitationChip from "./CitationChip";

export interface ChatThreadProps {
  messages: ChatMessage[];
  busy?: boolean;
  stopping?: boolean;
  phase?: string;
  streamError?: string;
  /** 空会话时展示（快捷 prompt 等）。 */
  emptyState?: ReactNode;
  onCitation?: (citation: ChatCitation) => void;
  onRegenerate?: (message: ChatMessage, index: number) => void;
  onRetry?: (message: ChatMessage, index: number) => void;
  onRetryStream?: () => void;
  /** 会话标识变化时强制回到底部并清空“回到底部”提示。 */
  conversationKey?: string | number;
  className?: string;
  style?: CSSProperties;
  ariaLabel?: string;
}

const BOTTOM_THRESHOLD = 80;

const SMALL_BTN_STYLE: CSSProperties = {
  padding: "3px 8px",
  fontSize: 11,
  height: "auto",
  borderRadius: 7,
  gap: 4,
  lineHeight: 1.5,
};

function prettyStopReason(reason: string | undefined): string {
  const r = String(reason || "").trim();
  if (!r) return "";
  const k = r.toLowerCase();
  if (["user", "user_stop", "user_requested", "user_cancelled", "client_stop", "manual", "stop"].includes(k)) return "用户停止";
  if (k === "timeout" || k === "timed_out") return "超时";
  if (k === "session_deleted" || k === "deleted") return "会话已删除";
  return r;
}

export default function ChatThread({
  messages,
  busy = false,
  stopping = false,
  phase = "",
  streamError = "",
  emptyState,
  onCitation,
  onRegenerate,
  onRetry,
  onRetryStream,
  conversationKey,
  className = "",
  style,
  ariaLabel = "对话消息",
}: ChatThreadProps) {
  const feedRef = useRef<HTMLDivElement | null>(null);
  const atBottomRef = useRef(true);
  const [showJump, setShowJump] = useState(false);

  const doScrollToBottom = useCallback((smooth: boolean) => {
    const el = feedRef.current;
    atBottomRef.current = true;
    setShowJump(false);
    if (!el) return;
    try {
      el.scrollTo({ top: el.scrollHeight, behavior: smooth ? "smooth" : "auto" });
    } catch {
      el.scrollTop = el.scrollHeight;
    }
  }, []);

  const scheduleScroll = useCallback(
    (smooth: boolean) => {
      if (typeof window === "undefined") return;
      window.requestAnimationFrame(() => doScrollToBottom(smooth));
      // 某些浏览器在下一帧才完成布局（代码块/Markdown 高度变化），补一次。
      window.setTimeout(() => {
        if (atBottomRef.current) doScrollToBottom(false);
      }, 60);
    },
    [doScrollToBottom],
  );

  const onScroll = useCallback((e: UIEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    const near = distance <= BOTTOM_THRESHOLD;
    atBottomRef.current = near;
    setShowJump(near ? false : true);
  }, []);

  // 新消息 / 切换会话：强制回到底部。
  useEffect(() => {
    atBottomRef.current = true;
    setShowJump(false);
    scheduleScroll(false);
  }, [messages.length, conversationKey, scheduleScroll]);

  // 流式增量：只有用户接近底部时才跟随。
  useEffect(() => {
    if (atBottomRef.current) scheduleScroll(false);
  }, [messages, busy, scheduleScroll]);

  // 卸载时清理（scroll 定时器在 scheduleScroll 内部，60ms 后自行退出；此处无需额外处理）。

  let lastAssistantIndex = -1;
  for (let i = 0; i < messages.length; i += 1) {
    if (messages[i].role === "assistant") lastAssistantIndex = i;
  }
  const hasStreaming = messages.some((m) => m.role === "assistant" && m.status === "streaming");
  const retryHandler = onRetry ?? onRegenerate;

  return (
    <div
      className={className}
      style={{
        display: "flex",
        flexDirection: "column",
        flex: 1,
        minHeight: 0,
        position: "relative",
        ...style,
      }}
    >
      <style>{`
        @keyframes qsChatBlink { 0%, 49% { opacity: 1; } 50%, 100% { opacity: 0; } }
        @keyframes qsChatSpin { to { transform: rotate(360deg); } }
        .qs-chat-cursor { display: inline-block; margin-left: 2px; color: var(--accent); animation: qsChatBlink 1s steps(1, end) infinite; font-weight: 700; }
        .qs-chat-spin { animation: qsChatSpin 1s linear infinite; }
        .qs-chat-action { box-shadow: none !important; }
      `}</style>

      <div
        ref={feedRef}
        className="chat-feed"
        role="log"
        aria-label={ariaLabel}
        aria-busy={busy || undefined}
        onScroll={onScroll}
        style={{ padding: "6px 4px 10px", gap: 14, scrollbarGutter: "stable", overscrollBehavior: "contain" }}
      >
        {streamError ? (
          <div
            role="alert"
            style={{
              border: "1px solid var(--bad)",
              background: "var(--bad-soft)",
              color: "var(--bad)",
              borderRadius: 10,
              padding: "8px 10px",
              fontSize: 12,
              lineHeight: 1.55,
              display: "flex",
              alignItems: "center",
              gap: 8,
              flexWrap: "wrap",
            }}
          >
            <Icon name="x" size={13} />
            <span style={{ flex: 1, minWidth: 160, overflowWrap: "anywhere" }}>{streamError}</span>
            {onRetryStream ? (
              <button type="button" className="ghost qs-chat-action" onClick={onRetryStream} style={SMALL_BTN_STYLE}>
                <Icon name="refresh" size={11} /> 重试
              </button>
            ) : null}
          </div>
        ) : null}

        {messages.length === 0 ? (
          busy ? (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start" }}>
              <div className="bubble assistant" style={{ whiteSpace: "normal", maxWidth: "100%" }}>
                <span className="muted" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <Icon name="refresh" size={13} className="qs-chat-spin" /> {phase || "处理中…"}
                  <span className="qs-chat-cursor">▍</span>
                </span>
              </div>
            </div>
          ) : (
            <div style={{ margin: "auto 0", width: "100%" }}>
              {emptyState ?? (
                <div className="muted" style={{ textAlign: "center", padding: "36px 12px", fontSize: 12.5 }}>
                  还没有消息，说说你想做什么。
                </div>
              )}
            </div>
          )
        ) : (
          messages.map((m, i) => {
            if (m.role === "user") {
              return (
                <div key={`${String(m.id)}-${i}`} style={{ display: "flex", justifyContent: "flex-end", minWidth: 0 }}>
                  <div
                    className="bubble user"
                    style={{
                      maxWidth: "82%",
                      whiteSpace: "pre-wrap",
                      overflowWrap: "anywhere",
                      wordBreak: "break-word",
                      opacity: m.local ? 0.92 : 1,
                    }}
                  >
                    {m.content}
                  </div>
                </div>
              );
            }

            const streaming = m.status === "streaming";
            const isLastAssistant = i === lastAssistantIndex;
            const toolEvents = m.tool_events && m.tool_events.length ? m.tool_events : [];
            const citations = m.citations && m.citations.length ? m.citations : [];
            const model = m.meta && typeof m.meta.model === "string" ? m.meta.model : "";
            const canRegenerate = isLastAssistant && !busy && m.status !== "error" && typeof onRegenerate === "function";
            const canRetry = isLastAssistant && !busy && m.status === "error" && typeof retryHandler === "function";
            const showStopped = m.status === "stopped";
            const showError = m.status === "error" && !!m.error;

            return (
              <div
                key={`${String(m.id)}-${i}`}
                data-message-id={String(m.id)}
                data-message-status={m.status || ""}
                style={{ display: "flex", flexDirection: "column", alignItems: "flex-start", gap: 6, maxWidth: "94%", minWidth: 0 }}
              >
                {toolEvents.length > 0 ? (
                  <div style={{ display: "grid", gap: 6, width: "100%", minWidth: 0, maxWidth: 560 }}>
                    {toolEvents.map((te, ti) => (
                      <ChatToolCard key={`${te.call_id || "tool"}-${ti}`} event={te} onCitation={onCitation} />
                    ))}
                  </div>
                ) : null}

                <div
                  className="bubble assistant"
                  style={{
                    maxWidth: "100%",
                    whiteSpace: "normal",
                    overflowWrap: "anywhere",
                    opacity: streaming ? 0.98 : 1,
                    minWidth: 0,
                  }}
                >
                  {m.content ? (
                    <ChatMarkdown content={m.content} />
                  ) : streaming ? (
                    <span className="muted" style={{ fontSize: 12.5 }}>
                      正在{toolEvents.length ? "调用工具" : "思考"}…
                    </span>
                  ) : showStopped ? (
                    <span className="muted" style={{ fontSize: 12.5 }}>
                      （未生成内容）
                    </span>
                  ) : showError ? (
                    <span className="muted" style={{ fontSize: 12.5 }}>
                      （生成失败）
                    </span>
                  ) : null}
                  {streaming ? (
                    <span className="qs-chat-cursor" aria-hidden="true">
                      ▍
                    </span>
                  ) : null}
                </div>

                {showError ? (
                  <div
                    role="alert"
                    style={{
                      display: "flex",
                      alignItems: "flex-start",
                      gap: 7,
                      border: "1px solid var(--bad)",
                      background: "var(--bad-soft)",
                      color: "var(--bad)",
                      borderRadius: 9,
                      padding: "6px 9px",
                      fontSize: 11.5,
                      lineHeight: 1.55,
                      maxWidth: "100%",
                      minWidth: 0,
                      flexWrap: "wrap",
                    }}
                  >
                    <span style={{ marginTop: 1, display: "inline-flex", flexShrink: 0 }}>
                      <Icon name="x" size={12} />
                    </span>
                    <span style={{ flex: 1, minWidth: 140, overflowWrap: "anywhere" }}>生成失败：{m.error}</span>
                    {canRetry ? (
                      <button
                        type="button"
                        className="ghost qs-chat-action"
                        onClick={() => retryHandler?.(m, i)}
                        style={{ ...SMALL_BTN_STYLE, color: "var(--bad)", borderColor: "var(--bad)", background: "transparent" }}
                        title="重试这条回复"
                      >
                        <Icon name="refresh" size={11} /> 重试
                      </button>
                    ) : null}
                  </div>
                ) : null}

                {citations.length > 0 ? (
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 5, alignItems: "center", minWidth: 0 }}>
                    {citations.map((c, ci) => (
                      <CitationChip key={`${c.kind}-${c.ref}-${ci}`} citation={c} onCitation={onCitation} />
                    ))}
                  </div>
                ) : null}

                <div
                  className="muted"
                  style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: 10.5, lineHeight: 1.5, paddingLeft: 2 }}
                >
                  {m.created_at ? (
                    <span title={absTime(m.created_at)}>{relTime(m.created_at)}</span>
                  ) : null}
                  {typeof m.tokens === "number" && m.tokens > 0 ? <span>{m.tokens} tokens</span> : null}
                  {model ? <span className="mono" style={{ fontSize: 10.5 }}>{model}</span> : null}
                  {showStopped ? (
                    <span style={{ color: "var(--warn)", display: "inline-flex", alignItems: "center", gap: 4 }}>
                      <Icon name="stop" size={10} /> 已停止{!streaming && prettyStopReason(m.stop_reason) ? `：${prettyStopReason(m.stop_reason)}` : ""}
                    </span>
                  ) : null}
                  {m.status === "error" && !showError ? (
                    <span style={{ color: "var(--bad)", display: "inline-flex", alignItems: "center", gap: 4 }}>
                      <Icon name="x" size={10} /> 生成失败
                    </span>
                  ) : null}
                  {canRegenerate ? (
                    <button
                      type="button"
                      className="ghost qs-chat-action"
                      onClick={() => onRegenerate?.(m, i)}
                      style={SMALL_BTN_STYLE}
                      title="重新生成这条回复"
                    >
                      <Icon name="refresh" size={11} /> 重新生成
                    </button>
                  ) : null}
                </div>
              </div>
            );
          })
        )}

        {busy && messages.length > 0 && !hasStreaming ? (
          <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start" }}>
            <div className="bubble assistant" style={{ whiteSpace: "normal", maxWidth: "100%" }}>
              <span className="muted" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <Icon name="refresh" size={13} className="qs-chat-spin" /> {phase || (stopping ? "正在停止…" : "处理中…")}
                <span className="qs-chat-cursor">▍</span>
              </span>
            </div>
          </div>
        ) : null}

        {busy && phase && hasStreaming ? (
          <div className="muted" style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 11, paddingLeft: 4 }}>
            <Icon name="refresh" size={11} className="qs-chat-spin" /> {phase}
          </div>
        ) : null}
      </div>

      {showJump ? (
        <button
          type="button"
          onClick={() => doScrollToBottom(true)}
          title="回到底部"
          style={{
            position: "absolute",
            left: "50%",
            bottom: 10,
            transform: "translateX(-50%)",
            zIndex: 5,
            padding: "5px 12px",
            fontSize: 11.5,
            borderRadius: 999,
            border: "1px solid var(--line)",
            background: "var(--surface)",
            color: "var(--text-2)",
            boxShadow: "var(--shadow)",
            height: "auto",
            gap: 4,
          }}
        >
          回到底部 <Icon name="chevron" size={11} />
        </button>
      ) : null}
    </div>
  );
}
