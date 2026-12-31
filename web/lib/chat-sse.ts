/**
 * 纯函数 SSE 解析 + fetch POST 流式消费（Chat v2）。
 *
 * 处理：分块（chunk 可切在 \r\n 中间/JSON 中间）、CRLF / CR / LF、多行 data、
 * 注释行（`: ping`）、event/id/retry 字段、流结束时无换行的尾巴。
 * 解析器与 fetch 解耦，便于单测；consume 部分负责 Authorization 与 ReadableStream。
 */
import { ApiError, apiErrorFromBody, isAbortError } from "./chat-errors";
import {
  idKey,
  normalizeCitation,
  normalizeMessage,
  normalizeProposal,
  normalizeSession,
  type ChatCitation,
  type ChatMessage,
  type ChatProposal,
  type ChatSession,
  type ChatStreamEvent,
  type ChatStreamRequest,
  type ChatUsage,
} from "./chat-types";

const TOKEN_KEY = "qsight.token";

/** 读取 localStorage qsight.token（SSR / 隐私模式下返回空串）。 */
export function readChatToken(): string {
  try {
    if (typeof localStorage !== "undefined") return localStorage.getItem(TOKEN_KEY) || "";
  } catch {
    /* ignore */
  }
  return "";
}

/* ------------------------------------------------------------------ */
/* SSE 解析                                                            */
/* ------------------------------------------------------------------ */

export interface SseEvent {
  /** 事件名；未指定时为 "message"。 */
  event: string;
  /** 多行 data 以 "\n" 连接。 */
  data: string;
  id?: string;
  retry?: number;
}

export interface SseParser {
  /** 喂入一个文本分块，返回本次完整解析出的事件（可能为空数组）。 */
  push(chunk: string): SseEvent[];
  /** 流结束：冲刷残余缓冲并派发未完成事件。 */
  flush(): SseEvent[];
  /** 清空全部内部状态，便于复用。 */
  reset(): void;
  /** 当前尚未成行的缓冲（调试/测试用）。 */
  pending(): string;
}

export function createSseParser(onComment?: (comment: string) => void): SseParser {
  let buffer = "";
  let dataLines: string[] = [];
  let eventName = "";
  let lastId: string | undefined;
  let sawFirstChunk = false;

  function dispatch(out: SseEvent[]) {
    if (!dataLines.length) {
      // 只有 event 字段、没有 data 的块按 SSE 规范不派发。
      eventName = "";
      return;
    }
    const ev: SseEvent = { event: eventName || "message", data: dataLines.join("\n") };
    if (lastId !== undefined) ev.id = lastId;
    out.push(ev);
    dataLines = [];
    eventName = "";
  }

  function handleLine(line: string, out: SseEvent[]) {
    if (line === "") {
      dispatch(out);
      return;
    }
    if (line.startsWith(":")) {
      // 注释 / 心跳（": ping"）——忽略，但通知调用方。
      try {
        onComment?.(line.slice(1));
      } catch {
        /* ignore */
      }
      return;
    }
    const idx = line.indexOf(":");
    const field = idx < 0 ? line : line.slice(0, idx);
    let value = idx < 0 ? "" : line.slice(idx + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    switch (field) {
      case "data":
        dataLines.push(value);
        break;
      case "event":
        eventName = value.trim();
        break;
      case "id":
        if (!value.includes("\u0000")) lastId = value;
        break;
      case "retry": {
        const n = Number(value);
        if (Number.isFinite(n) && n >= 0) {
          /* SSE 重连时间：本项目不用 EventSource，记录但不处理 */
        }
        break;
      }
      default:
        // 未知字段忽略（SSE 规范要求）。
        break;
    }
  }

  function push(chunk: string): SseEvent[] {
    const out: SseEvent[] = [];
    let text = typeof chunk === "string" ? chunk : String(chunk ?? "");
    if (!sawFirstChunk) {
      sawFirstChunk = true;
      if (text.charCodeAt(0) === 0xfeff) text = text.slice(1); // BOM
    }
    buffer += text;
    let consumed = 0;
    let idx = 0;
    while (idx < buffer.length) {
      const ch = buffer[idx];
      if (ch === "\n") {
        handleLine(buffer.slice(consumed, idx), out);
        idx += 1;
        consumed = idx;
      } else if (ch === "\r") {
        // 分块可能刚好切在 \r 与 \n 之间：等下一块再判定。
        if (idx + 1 >= buffer.length) break;
        handleLine(buffer.slice(consumed, idx), out);
        if (buffer[idx + 1] === "\n") idx += 2;
        else idx += 1;
        consumed = idx;
      } else {
        idx += 1;
      }
    }
    buffer = buffer.slice(consumed);
    return out;
  }

  function flush(): SseEvent[] {
    const out: SseEvent[] = [];
    if (buffer.length) {
      if (buffer === "\r") {
        // 只有一个 CR 行结束符：视为空行。
        handleLine("", out);
      } else if (buffer.endsWith("\r")) {
        handleLine(buffer.slice(0, -1), out);
      } else {
        handleLine(buffer, out);
      }
      buffer = "";
    }
    dispatch(out);
    return out;
  }

  function reset() {
    buffer = "";
    dataLines = [];
    eventName = "";
    lastId = undefined;
    sawFirstChunk = false;
  }

  return { push, flush, reset, pending: () => buffer };
}

/** 一次性解析整段 SSE 文本。 */
export function parseSse(text: string, onComment?: (comment: string) => void): SseEvent[] {
  const parser = createSseParser(onComment);
  const events = parser.push(String(text ?? ""));
  return events.concat(parser.flush());
}

/* ------------------------------------------------------------------ */
/* SseEvent -> 类型化 ChatStreamEvent                                  */
/* ------------------------------------------------------------------ */

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function str(v: unknown, fallback = ""): string {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return fallback;
}

function rawId(v: unknown): string | number | undefined {
  if (typeof v === "string" && v !== "") return v;
  if (typeof v === "number" && Number.isFinite(v)) return v;
  return undefined;
}

function parseData(data: string): unknown {
  if (!data) return null;
  try {
    return JSON.parse(data);
  } catch {
    return undefined; // 非 JSON data（未知事件）
  }
}

/** 把一条原始 SSE 事件映射为 ChatStreamEvent；无法识别时返回 unknown/ping。 */
export function toChatStreamEvent(ev: SseEvent): ChatStreamEvent {
  let parsed: unknown;
  try {
    parsed = parseData(ev.data);
  } catch {
    parsed = undefined;
  }
  const rec: Record<string, unknown> = isObj(parsed) ? parsed : {};
  let name = ev.event && ev.event !== "message" ? ev.event : "";
  if (!name) name = str(rec.type) || str(rec.event) || str(rec.event_type) || "message";
  if (name === "ping" || name === ":ping") return { type: "ping", raw: rec };
  if (!isObj(parsed)) {
    return { type: "unknown", event: name, raw: parsed, data: ev.data };
  }

  switch (name) {
    case "session": {
      const sessionRaw = rec.session;
      const session: ChatSession | null = isObj(sessionRaw) ? normalizeSession(sessionRaw) : null;
      const userMessage = isObj(rec.user_message) ? normalizeMessage(rec.user_message) : null;
      const assistantMessage = isObj(rec.assistant_message) ? normalizeMessage(rec.assistant_message) : null;
      const userId = rawId(rec.user_message_id) ?? (userMessage && idKey(userMessage.id) !== "" ? userMessage.id : undefined);
      const assistantId =
        rawId(rec.assistant_message_id) ?? (assistantMessage && idKey(assistantMessage.id) !== "" ? assistantMessage.id : undefined);
      return {
        type: "session",
        session: session && session.id ? session : null,
        run_id: str(rec.run_id),
        user_message_id: userId,
        assistant_message_id: assistantId,
        user_message: userMessage,
        assistant_message: assistantMessage,
        raw: rec,
      };
    }
    case "status":
      return {
        type: "status",
        phase: str(rec.phase) || undefined,
        message: str(rec.message ?? rec.detail) || undefined,
        status: str(rec.status) || undefined,
        run_id: str(rec.run_id) || undefined,
        raw: rec,
      };
    case "assistant.delta": {
      const delta = typeof rec.delta === "string" ? rec.delta : typeof rec.content === "string" ? rec.content : "";
      return {
        type: "assistant.delta",
        run_id: str(rec.run_id) || undefined,
        message_id: rawId(rec.message_id ?? rec.messageId),
        delta,
        raw: rec,
      };
    }
    case "tool.start":
      return {
        type: "tool.start",
        run_id: str(rec.run_id) || undefined,
        message_id: rawId(rec.message_id),
        call_id: str(rec.call_id ?? rec.callId) || `call-${Date.now()}`,
        tool: str(rec.tool ?? rec.name, "tool") || "tool",
        args: rec.args ?? rec.arguments ?? rec.input,
        raw: rec,
      };
    case "tool.result":
      return {
        type: "tool.result",
        run_id: str(rec.run_id) || undefined,
        message_id: rawId(rec.message_id),
        call_id: str(rec.call_id ?? rec.callId) || `call-${Date.now()}`,
        tool: str(rec.tool ?? rec.name) || undefined,
        status: str(rec.status, "ok") || "ok",
        result_excerpt:
          typeof rec.result_excerpt === "string"
            ? rec.result_excerpt
            : typeof rec.excerpt === "string"
              ? rec.excerpt
              : typeof rec.result === "string"
                ? rec.result
                : undefined,
        ms: typeof rec.ms === "number" ? rec.ms : typeof rec.duration_ms === "number" ? rec.duration_ms : undefined,
        refs: Array.isArray(rec.refs) ? rec.refs : undefined,
        raw: rec,
      };
    case "citation": {
      const cRaw = rec.citation ?? rec;
      if (!isObj(cRaw) && typeof cRaw !== "string") {
        return { type: "unknown", event: name, raw: parsed, data: ev.data };
      }
      const citation: ChatCitation = normalizeCitation(cRaw);
      if (!citation.ref && !citation.kind) {
        return { type: "unknown", event: name, raw: parsed, data: ev.data };
      }
      return {
        type: "citation",
        run_id: str(rec.run_id) || undefined,
        message_id: rawId(rec.message_id),
        citation,
        raw: rec,
      };
    }
    case "action.proposed": {
      const pRaw = rec.proposal ?? rec;
      if (!isObj(pRaw)) return { type: "unknown", event: name, raw: parsed, data: ev.data };
      const proposal: ChatProposal = normalizeProposal(pRaw);
      if (idKey(proposal.id) === "" && !proposal.kind) return { type: "unknown", event: name, raw: parsed, data: ev.data };
      return {
        type: "action.proposed",
        run_id: str(rec.run_id) || undefined,
        message_id: rawId(rec.message_id),
        proposal,
        raw: rec,
      };
    }
    case "done": {
      const message: ChatMessage | null = isObj(rec.message) ? normalizeMessage(rec.message) : null;
      const usage: ChatUsage | undefined = isObj(rec.usage) ? (rec.usage as ChatUsage) : undefined;
      return {
        type: "done",
        run_id: str(rec.run_id) || undefined,
        message_id: rawId(rec.message_id ?? rec.messageId),
        message,
        usage,
        model: str(rec.model) || undefined,
        raw: rec,
      };
    }
    case "stopped": {
      const message: ChatMessage | null = isObj(rec.message) ? normalizeMessage(rec.message) : null;
      return {
        type: "stopped",
        run_id: str(rec.run_id) || undefined,
        message_id: rawId(rec.message_id ?? rec.messageId),
        message,
        reason: str(rec.reason ?? rec.stop_reason) || undefined,
        raw: rec,
      };
    }
    case "error": {
      const rawErr = rec.error ?? rec.message ?? rec.detail;
      let msg = "";
      if (typeof rawErr === "string") msg = rawErr;
      else if (rawErr && typeof rawErr === "object") {
        const o = rawErr as Record<string, unknown>;
        msg = str(o.message ?? o.detail ?? o.error) || "";
      }
      return {
        type: "error",
        run_id: str(rec.run_id) || undefined,
        message_id: rawId(rec.message_id ?? rec.messageId),
        error: msg || "对话生成失败",
        retryable: typeof rec.retryable === "boolean" ? rec.retryable : undefined,
        raw: rec,
      };
    }
    default:
      return { type: "unknown", event: name, raw: parsed, data: ev.data };
  }
}

/* ------------------------------------------------------------------ */
/* 流式消费                                                            */
/* ------------------------------------------------------------------ */

export interface ChatStreamHandlers {
  /** 归一化事件回调；ping / 注释不会触发。 */
  onEvent: (ev: ChatStreamEvent) => void;
  /** 收到 SSE 注释（如 ": ping" 心跳）时回调。 */
  onComment?: (comment: string) => void;
  /** 响应头到达、开始读流时回调。 */
  onOpen?: () => void;
  /** 每读到一块数据（用于空闲看门狗）。 */
  onActivity?: () => void;
}

export interface PostChatStreamOptions extends ChatStreamHandlers {
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  /** 默认 /api/chat/stream。 */
  url?: string;
  /** 覆盖 Authorization token；默认读 localStorage qsight.token。 */
  token?: string;
}

function errorResultFromSyncPayload(data: unknown): never {
  throw new ApiError(502, "对话服务未返回流式响应，且同步结果不完整", { retryable: true, body: data });
}

/** 服务端若忽略 Accept 返回普通 JSON（旧接口/代理），转成等价的 session + done 事件。 */
function emitFromSyncJson(data: unknown, handlers: ChatStreamHandlers) {
  if (!isObj(data)) errorResultFromSyncPayload(data);
  const rec = data as Record<string, unknown>;
  if (rec.error && !rec.reply && !rec.session && !isObj(rec.message)) {
    throw apiErrorFromBody(502, { detail: rec.error }, "对话服务返回错误", "");
  }
  const sessionRaw = isObj(rec.session)
    ? rec.session
    : typeof rec.session_id === "string" && rec.session_id
      ? { id: rec.session_id, task_id: rec.task_id, finding_id: rec.finding_id, mode: rec.mode, title: rec.title }
      : null;
  const session = sessionRaw ? normalizeSession(sessionRaw) : null;
  const messageRaw: Record<string, unknown> = isObj(rec.message)
    ? (rec.message as Record<string, unknown>)
    : {
        id: rawId(rec.message_id) ?? `sync-${Date.now()}`,
        session_id: session?.id || str(rec.session_id),
        role: "assistant",
        content: typeof rec.reply === "string" ? rec.reply : str(rec.content),
        tool_calls: rec.tool_calls,
        status: "done",
      };
  const message = normalizeMessage(messageRaw);
  if (session && session.id) {
    handlers.onEvent({
      type: "session",
      session,
      run_id: str(rec.run_id),
      assistant_message_id: message.id,
      assistant_message: message,
      raw: rec,
    });
  }
  handlers.onEvent({
    type: "done",
    run_id: str(rec.run_id) || undefined,
    message_id: rawId(rec.message_id) ?? message.id,
    message,
    model: str(rec.model) || undefined,
    raw: rec,
  });
}

/**
 * POST 对话流并消费 SSE。抛 ApiError（含 status/detail）或 AbortError。
 * 调用方通过 signal 取消；读流结束（正常关闭）时 resolve。
 */
export async function postChatStream(payload: ChatStreamRequest, opts: PostChatStreamOptions): Promise<void> {
  const fetchFn: typeof fetch | undefined = opts.fetchImpl ?? (typeof fetch !== "undefined" ? fetch : undefined);
  if (!fetchFn) throw new ApiError(0, "当前环境不支持 fetch，无法发起流式对话", { retryable: false });
  const token = opts.token !== undefined ? opts.token : readChatToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "text/event-stream",
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  let res: Response;
  try {
    res = await fetchFn(opts.url ?? "/api/chat/stream", {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      signal: opts.signal,
      cache: "no-store",
    });
  } catch (e) {
    if (isAbortError(e) || opts.signal?.aborted) throw e;
    throw new ApiError(0, `无法连接对话服务：${e instanceof Error ? e.message : String(e)}`, {
      retryable: true,
      cause: e,
    });
  }

  if (!res.ok) {
    let text = "";
    try {
      text = await res.text();
    } catch {
      /* ignore */
    }
    let data: unknown = text;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        /* 保留原始文本 */
      }
    }
    throw apiErrorFromBody(res.status, data, res.statusText || `HTTP ${res.status}`, text);
  }

  const ctype = (res.headers.get("content-type") || "").toLowerCase();
  opts.onOpen?.();

  // 非 SSE（旧接口/代理降级）：按 JSON 处理。
  if (ctype.includes("application/json")) {
    const text = await res.text();
    let data: unknown = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      throw new ApiError(502, "对话服务返回了无法解析的 JSON", { retryable: true, body: text });
    }
    emitFromSyncJson(data, opts);
    return;
  }

  const dispatch = (ev: SseEvent) => {
    const mapped = toChatStreamEvent(ev);
    if (mapped.type === "ping") return;
    opts.onEvent(mapped);
  };

  const parser = createSseParser(opts.onComment);
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) opts.onActivity?.();
        const chunk = decoder.decode(value, { stream: true });
        for (const ev of parser.push(chunk)) dispatch(ev);
      }
      const tail = decoder.decode();
      if (tail) for (const ev of parser.push(tail)) dispatch(ev);
      for (const ev of parser.flush()) dispatch(ev);
    } finally {
      try {
        reader.releaseLock();
      } catch {
        /* ignore */
      }
    }
  } else {
    // 极旧环境兜底：一次性文本。
    const text = await res.text();
    for (const ev of parseSse(text, opts.onComment)) dispatch(ev);
  }
}
