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
        className="chat-feed u-padding-6px-4px-10px u-gap-14px u-scrollbar-gutter-stable u-overscroll-behavior-contain"
        role="log"
        aria-label={ariaLabel}
        aria-busy={busy || undefined}
        onScroll={onScroll}

      >
        {streamError ? (
          <div
            role="alert"
            className="text-sm u-border-1px-solid-var-bad u-background-var-bad-soft text-bad u-border-radius-10px u-padding-8px-10px u-line-height-1-55 flex items-center u-gap-8px flex-wrap"

          >
            <Icon name="x" size={13} />
            <span className="flex-1 u-min-width-160px u-overflow-wrap-anywhere" >{streamError}</span>
            {onRetryStream ? (
              <button type="button" className="ghost qs-chat-action text-xs" onClick={onRetryStream} style={SMALL_BTN_STYLE}>
                <Icon name="refresh" size={11} /> 重试
              </button>
            ) : null}
          </div>
        ) : null}

        {messages.length === 0 ? (
          busy ? (
            <div className="flex flex-col items-start" >
              <div className="bubble assistant u-white-space-normal u-max-width-100" >
                <span className="muted inline-flex items-center u-gap-6px" >
                  <Icon name="refresh" size={13} className="qs-chat-spin" /> {phase || "处理中…"}
                  <span className="qs-chat-cursor">▍</span>
                </span>
              </div>
            </div>
          ) : (
            <div className="u-margin-auto-0 u-width-100" >
              {emptyState ?? (
                <div className="muted text-base u-text-align-center u-padding-36px-12px" >
                  还没有消息，说说你想做什么。
                </div>
              )}
            </div>
          )
        ) : (
          messages.map((m, i) => {
            if (m.role === "user") {
              return (
                <div className="flex justify-end u-min-width-0px" key={`${String(m.id)}-${i}`} >
                  <div
                    className="bubble user u-max-width-82 pre-wrap u-overflow-wrap-anywhere u-word-break-break-word"
                    style={{ opacity: m.local ? 0.92 : 1 }}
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
              <div className="flex flex-col items-start u-gap-6px u-max-width-94 u-min-width-0px"
                key={`${String(m.id)}-${i}`}
                data-message-id={String(m.id)}
                data-message-status={m.status || ""}

              >
                {toolEvents.length > 0 ? (
                  <div className="u-display-grid u-gap-6px u-width-100 u-min-width-0px u-max-width-560px" >
                    {toolEvents.map((te, ti) => (
                      <ChatToolCard key={`${te.call_id || "tool"}-${ti}`} event={te} onCitation={onCitation} />
                    ))}
                  </div>
                ) : null}

                <div
                  className="bubble assistant u-max-width-100 u-white-space-normal u-overflow-wrap-anywhere u-min-width-0px"
                  style={{ opacity: streaming ? 0.98 : 1 }}
                >
                  {m.content ? (
                    <ChatMarkdown content={m.content} />
                  ) : streaming ? (
                    <span className="muted text-base">
                      正在{toolEvents.length ? "调用工具" : "思考"}…
                    </span>
                  ) : showStopped ? (
                    <span className="muted text-base">
                      （未生成内容）
                    </span>
                  ) : showError ? (
                    <span className="muted text-base">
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
                    className="text-sm flex items-start u-gap-7px u-border-1px-solid-var-bad u-background-var-bad-soft text-bad u-border-radius-9px u-padding-6px-9px u-line-height-1-55 u-max-width-100 u-min-width-0px flex-wrap"

                  >
                    <span className="u-margin-top-1px inline-flex flex-shrink-0" >
                      <Icon name="x" size={12} />
                    </span>
                    <span className="flex-1 u-min-width-140px u-overflow-wrap-anywhere" >生成失败：{m.error}</span>
                    {canRetry ? (
                      <button
                        type="button"
                        className="ghost qs-chat-action text-xs text-bad u-border-color-var-bad u-background-transparent"
                        onClick={() => retryHandler?.(m, i)}
                        style={{ ...SMALL_BTN_STYLE }}
                        title="重试这条回复"
                      >
                        <Icon name="refresh" size={11} /> 重试
                      </button>
                    ) : null}
                  </div>
                ) : null}

                {citations.length > 0 ? (
                  <div className="flex flex-wrap u-gap-5px items-center u-min-width-0px" >
                    {citations.map((c, ci) => (
                      <CitationChip key={`${c.kind}-${c.ref}-${ci}`} citation={c} onCitation={onCitation} />
                    ))}
                  </div>
                ) : null}

                <div
                  className="muted text-2xs flex items-center gap-8 flex-wrap u-line-height-1-5 u-padding-left-2px"

                >
                  {m.created_at ? (
                    <span title={absTime(m.created_at)}>{relTime(m.created_at)}</span>
                  ) : null}
                  {typeof m.tokens === "number" && m.tokens > 0 ? <span>{m.tokens} tokens</span> : null}
                  {model ? <span className="mono text-2xs">{model}</span> : null}
                  {showStopped ? (
                    <span className="text-warn inline-flex items-center u-gap-4px" >
                      <Icon name="stop" size={10} /> 已停止{!streaming && prettyStopReason(m.stop_reason) ? `：${prettyStopReason(m.stop_reason)}` : ""}
                    </span>
                  ) : null}
                  {m.status === "error" && !showError ? (
                    <span className="text-bad inline-flex items-center u-gap-4px" >
                      <Icon name="x" size={10} /> 生成失败
                    </span>
                  ) : null}
                  {canRegenerate ? (
                    <button
                      type="button"
                      className="ghost qs-chat-action text-xs"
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
          <div className="flex flex-col items-start" >
            <div className="bubble assistant u-white-space-normal u-max-width-100" >
              <span className="muted inline-flex items-center u-gap-6px" >
                <Icon name="refresh" size={13} className="qs-chat-spin" /> {phase || (stopping ? "正在停止…" : "处理中…")}
                <span className="qs-chat-cursor">▍</span>
              </span>
            </div>
          </div>
        ) : null}

        {busy && phase && hasStreaming ? (
          <div className="muted text-xs flex items-center gap-4 u-padding-left-4px" >
            <Icon name="refresh" size={11} className="qs-chat-spin" /> {phase}
          </div>
        ) : null}
      </div>

      {showJump ? (
        <button
          type="button"
          className="text-sm u-position-absolute u-left-50 u-bottom-10px u-transform-translateX-50 u-z-index-5 u-padding-5px-12px u-border-radius-999px u-border-1px-solid-var-line u-background-var-surface text-dim u-box-shadow-var-shadow u-height-auto u-gap-4px"
          onClick={() => doScrollToBottom(true)}
          title="回到底部"

        >
          回到底部 <Icon name="chevron" size={11} />
        </button>
      ) : null}
    </div>
  );
}
