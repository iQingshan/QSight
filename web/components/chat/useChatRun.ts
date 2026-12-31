"use client";
/**
 * useChatRun：Chat v2 流式运行状态机（主对话页与 Sidecar 共用）。
 *
 * 负责：乐观消息 → SSE 事件合并（session/delta/tool/citation/proposal/done/stopped/error）
 * → 停止 / 重新生成 / 重试 / 会话切换取消 / 提案确认拒绝 / 提案刷新。
 * 所有异步回调访问最新值都通过 ref，避免闭包过期。
 */
import { useEffect, useRef, useState } from "react";
import {
  ApiError,
  confirmProposal as apiConfirmProposal,
  errorText,
  getMessages,
  isAbortError,
  listProposals,
  rejectProposal as apiRejectProposal,
  stopSession,
  streamChat,
} from "@/lib/chat-api";
import {
  idKey,
  normalizeCitation,
  normalizeMessage,
  usageTotal,
  type ChatMessage,
  type ChatProposal,
  type ChatSession,
  type ChatStreamEvent,
  type ChatStreamRequest,
  type ChatToolEvent,
  type ChatUsage,
} from "@/lib/chat-types";

export type SendOutcome = "ok" | "stopped" | "restore" | "cancelled" | "busy";

export interface SendResult {
  outcome: SendOutcome;
  /** 本次运行所属会话（若会话事件已到达 / 已有会话）。用于发送失败后把草稿恢复到正确会话。 */
  sessionId: string;
}

export interface SendParams {
  sessionId?: string;
  taskId?: string;
  findingId?: string | number;
  mode?: string;
}

export interface UseChatRunOptions {
  /** 新建会话（或后端返回会话信息）时触发；load 不走这里。 */
  onSessionEvent?: (session: ChatSession, meta: { created: boolean; sessionId: string }) => void;
  /** 提案列表变化（SSE action.proposed / 确认 / 拒绝 / 刷新）。 */
  onProposalsChanged?: (proposals: ChatProposal[]) => void;
  /** 一次运行正常收尾（ok/stopped/restore），取消不算。 */
  onFinished?: (info: { sessionId: string; outcome: SendOutcome }) => void;
  /** 可展示错误（会同时写入消息错误或 streamError）。 */
  onError?: (message: string, info: { retryable?: boolean; source: "stream" }) => void;
}

interface ActiveRun {
  controller: AbortController;
  sessionId: string;
  assistantTempId: string;
  userTempId?: string;
  userRealId?: string | number;
  assistantRealId?: string | number;
  runId: string;
  text: string;
  terminal: boolean;
  cancelled: boolean;
  stopping: boolean;
  stopTimer: ReturnType<typeof setTimeout> | null;
  abortTimer: ReturnType<typeof setTimeout> | null;
  outcome: SendOutcome | null;
  fromRegenerate: boolean;
}

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function clearRunTimers(run: ActiveRun) {
  if (run.stopTimer) {
    clearTimeout(run.stopTimer);
    run.stopTimer = null;
  }
  if (run.abortTimer) {
    clearTimeout(run.abortTimer);
    run.abortTimer = null;
  }
}

const TOOL_STATUSES = new Set(["ok", "error", "denied", "pending_confirmation", "timeout", "running"]);

function mergeToolEvents(existing: ChatToolEvent[] | undefined, incoming: ChatToolEvent, isStart: boolean): ChatToolEvent[] {
  const list = existing ? existing.slice() : [];
  const idx = incoming.call_id ? list.findIndex((e) => e.call_id === incoming.call_id) : -1;
  if (idx >= 0) {
    const old = list[idx];
    const merged: ChatToolEvent = {
      ...old,
      ...(incoming.tool ? { tool: incoming.tool } : {}),
      ...(incoming.args !== undefined ? { args: incoming.args } : {}),
      ...(incoming.result_excerpt !== undefined ? { result_excerpt: incoming.result_excerpt } : {}),
      ...(incoming.ms !== undefined ? { ms: incoming.ms } : {}),
      ...(incoming.refs && incoming.refs.length ? { refs: incoming.refs } : {}),
    };
    if (isStart) {
      // 已收到 result 的卡片不会被迟到的 start 覆盖状态。
      const known = old.status && old.status !== "running" && TOOL_STATUSES.has(old.status);
      merged.status = known ? old.status : incoming.status || "running";
    } else {
      merged.status = incoming.status || "ok";
    }
    list[idx] = merged;
    return list;
  }
  list.push(incoming);
  return list;
}

function mergeProposal(base: ChatProposal, incoming: ChatProposal): ChatProposal {
  const out: ChatProposal = { ...base };
  if (incoming.id !== "" && incoming.id !== undefined && incoming.id !== null) out.id = incoming.id;
  if (incoming.session_id) out.session_id = incoming.session_id;
  if (incoming.task_id) out.task_id = incoming.task_id;
  if (incoming.finding_id !== undefined && incoming.finding_id !== null) out.finding_id = incoming.finding_id;
  if (incoming.kind) out.kind = incoming.kind;
  if (incoming.status) out.status = String(incoming.status).toLowerCase();
  if (incoming.created_at) out.created_at = incoming.created_at;
  if (incoming.decided_at) out.decided_at = incoming.decided_at;
  if (incoming.applied_ref) out.applied_ref = incoming.applied_ref;
  if (incoming.title) out.title = incoming.title;
  if (incoming.summary) out.summary = incoming.summary;
  if (incoming.run_id) out.run_id = incoming.run_id;
  if (incoming.idempotency_key) out.idempotency_key = incoming.idempotency_key;
  if (incoming.payload && Object.keys(incoming.payload).length) {
    out.payload = { ...(base.payload || {}), ...incoming.payload };
  }
  if (incoming.evidence_ids && incoming.evidence_ids.length) out.evidence_ids = incoming.evidence_ids;
  return out;
}

function pendingOnly(list: ChatProposal[]): ChatProposal[] {
  return list.filter((p) => String(p.status || "pending").toLowerCase() === "pending");
}

export function useChatRun(options: UseChatRunOptions = {}) {
  const optsRef = useRef(options);
  optsRef.current = options;

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [proposals, setProposals] = useState<ChatProposal[]>([]);
  const [busy, setBusy] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [phase, setPhase] = useState("");
  const [streamError, setStreamError] = useState("");

  const activeRef = useRef<ActiveRun | null>(null);
  const seqRef = useRef(0);
  const loadSeqRef = useRef(0);
  const viewSidRef = useRef("");
  const mountedRef = useRef(true);
  const messagesRef = useRef<ChatMessage[]>(messages);
  messagesRef.current = messages;
  const proposalsRef = useRef<ChatProposal[]>(proposals);
  proposalsRef.current = proposals;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      const run = activeRef.current;
      activeRef.current = null;
      if (run) {
        const sid = run.sessionId;
        const wasTerminal = run.terminal;
        run.cancelled = true;
        run.terminal = true;
        clearRunTimers(run);
        // 抽屉关闭 / 切 tab / 页面卸载：尽力通知服务端停止，避免后台空转生成。
        if (!wasTerminal && sid) {
          void stopSession(sid).catch(() => {
            /* ignore */
          });
        }
        try {
          run.controller.abort();
        } catch {
          /* ignore */
        }
      }
    };
  }, []);

  /* ---------------- 提案 ---------------- */

  const applyProposals = (next: ChatProposal[]) => {
    proposalsRef.current = next;
    if (mountedRef.current) setProposals(next);
    optsRef.current.onProposalsChanged?.(next);
  };

  const upsertProposal = (incoming: ChatProposal) => {
    if (idKey(incoming.id) === "") return;
    const prev = proposalsRef.current;
    const idx = prev.findIndex((p) => idKey(p.id) === idKey(incoming.id));
    const next = idx >= 0 ? prev.map((p, i) => (i === idx ? mergeProposal(p, incoming) : p)) : [...prev, incoming];
    applyProposals(next);
  };

  const refreshProposals = async (sid: string) => {
    if (!sid) return;
    try {
      const items = await listProposals({ session_id: sid });
      if (!mountedRef.current) return;
      if (viewSidRef.current !== sid) return;
      // 远端清单为准；但若本轮刚推送的 pending 提案尚未被列表接口返回，则保留它。
      const remoteIds = new Set(items.map((p) => idKey(p.id)));
      const localPending = pendingOnly(proposalsRef.current).filter(
        (p) => !remoteIds.has(idKey(p.id)) && (p.session_id === sid || !p.session_id),
      );
      applyProposals([...items, ...localPending]);
    } catch {
      /* 静默：保留本地提案 */
    }
  };

  const confirm = async (proposalId: string | number): Promise<ChatProposal> => {
    const res = await apiConfirmProposal(proposalId, true);
    const prev = proposalsRef.current.find((p) => idKey(p.id) === idKey(proposalId));
    const base: ChatProposal = prev ?? { id: proposalId, kind: "", payload: {}, status: "pending" };
    let next: ChatProposal;
    if (res.proposal) {
      next = mergeProposal(base, res.proposal);
      next.status = next.status && next.status !== "pending" ? next.status : "applied";
    } else {
      next = { ...base, status: "applied" };
    }
    next.status = String(next.status).toLowerCase();
    if (res.applied_ref) next.applied_ref = res.applied_ref;
    if (!next.decided_at) next.decided_at = new Date().toISOString();
    upsertProposal(next);
    return next;
  };

  const reject = async (proposalId: string | number): Promise<ChatProposal> => {
    const res = await apiRejectProposal(proposalId);
    const prev = proposalsRef.current.find((p) => idKey(p.id) === idKey(proposalId));
    const base: ChatProposal = prev ?? { id: proposalId, kind: "", payload: {}, status: "pending" };
    let next: ChatProposal;
    if (res.proposal) {
      next = mergeProposal(base, res.proposal);
      next.status = next.status && next.status !== "pending" ? next.status : "rejected";
    } else {
      next = { ...base, status: "rejected" };
    }
    next.status = String(next.status).toLowerCase();
    if (!next.decided_at) next.decided_at = new Date().toISOString();
    upsertProposal(next);
    return next;
  };

  /* ---------------- 消息补丁 ---------------- */

  const matchesRunMessage = (run: ActiveRun, m: ChatMessage): boolean => {
    const k = idKey(m.id);
    if (k === run.assistantTempId) return true;
    return run.assistantRealId !== undefined && k === idKey(run.assistantRealId);
  };

  const patchAssistant = (run: ActiveRun, updater: (m: ChatMessage) => ChatMessage, messageId?: string | number) => {
    if (!mountedRef.current) return;
    setMessages((prev) =>
      prev.map((m) => {
        const hit = matchesRunMessage(run, m) || (messageId !== undefined && idKey(m.id) === idKey(messageId));
        return hit ? updater(m) : m;
      }),
    );
  };

  const replaceAssistant = (run: ActiveRun, updater: (m: ChatMessage) => ChatMessage, messageId?: string | number) => {
    patchAssistant(run, updater, messageId);
  };

  const adoptAssistantId = (run: ActiveRun, id: string | number | undefined | null) => {
    if (id === undefined || id === null || idKey(id) === "" || run.assistantRealId !== undefined) return;
    run.assistantRealId = id;
    if (!mountedRef.current) return;
    setMessages((prev) =>
      prev.map((m) =>
        idKey(m.id) === run.assistantTempId ? { ...m, id, session_id: run.sessionId || m.session_id } : m,
      ),
    );
  };

  const finalizeAssistant = (
    run: ActiveRun,
    raw: ChatMessage | null,
    status: "done" | "stopped" | "error",
    extra: { error?: string; reason?: string; usage?: ChatUsage; model?: string; messageId?: string | number } = {},
  ): ((m: ChatMessage) => ChatMessage) => {
    return (m) => {
      const content = raw && raw.content ? raw.content : run.text || m.content || "";
      const citations = raw && raw.citations && raw.citations.length ? raw.citations : m.citations ?? [];
      const toolEvents = raw && raw.tool_events && raw.tool_events.length ? raw.tool_events : m.tool_events ?? [];
      const rawStatus = raw?.status ? String(raw.status).toLowerCase() : "";
      const finalStatus = rawStatus && rawStatus !== "streaming" ? rawStatus : status;
      const err =
        finalStatus === "error"
          ? extra.error || raw?.error || m.error || "对话生成失败"
          : raw?.error || undefined;
      const meta: Record<string, unknown> = {
        ...(m.meta ?? {}),
        ...(extra.model ? { model: extra.model } : {}),
        ...(raw?.meta ?? {}),
      };
      const tokens = raw?.tokens ?? usageTotal(extra.usage) ?? m.tokens;
      const finalId = raw && idKey(raw.id) !== "" ? raw.id : extra.messageId !== undefined && idKey(extra.messageId) !== "" ? extra.messageId : m.id;
      const out: ChatMessage = {
        ...m,
        id: finalId,
        session_id: raw?.session_id || run.sessionId || m.session_id || "",
        role: "assistant",
        content,
        citations,
        tool_events: toolEvents,
        status: finalStatus,
        created_at: raw?.created_at || m.created_at || new Date().toISOString(),
        run_id: raw?.run_id || run.runId || m.run_id,
        tokens,
        prompt_tokens: raw?.prompt_tokens ?? m.prompt_tokens,
        completion_tokens: raw?.completion_tokens ?? m.completion_tokens,
        local: undefined,
        stop_reason: finalStatus === "stopped" ? extra.reason || raw?.stop_reason || m.stop_reason : undefined,
      };
      if (raw?.tool_calls && raw.tool_calls.length) out.tool_calls = raw.tool_calls;
      if (err) out.error = err;
      else delete out.error;
      if (Object.keys(meta).length) out.meta = meta;
      return out;
    };
  };

  const removeOptimistic = (run: ActiveRun) => {
    if (!mountedRef.current) return;
    setMessages((prev) =>
      prev.filter((m) => {
        if (matchesRunMessage(run, m)) return false;
        if (run.userTempId && idKey(m.id) === run.userTempId) return false;
        if (run.userRealId !== undefined && idKey(m.id) === idKey(run.userRealId)) return false;
        return true;
      }),
    );
  };

  /** 失败：无会话时撤回乐观消息并回退草稿；已有会话时把错误挂到 assistant 消息上。 */
  const markRunError = (
    run: ActiveRun,
    msg: string,
    retryable?: boolean,
    messageId?: string | number,
    rawMessage?: ChatMessage | null,
  ) => {
    if (run.cancelled) return;
    if (!run.sessionId) {
      removeOptimistic(run);
      if (mountedRef.current) setStreamError(msg);
    } else {
      replaceAssistant(run, finalizeAssistant(run, rawMessage ?? null, "error", { error: msg, messageId }), messageId);
    }
    optsRef.current.onError?.(msg, { retryable, source: "stream" });
  };

  const finalizeStopped = (run: ActiveRun, rawMessage: ChatMessage | null, reason?: string) => {
    if (run.cancelled) return;
    if (!run.sessionId) {
      removeOptimistic(run);
      if (mountedRef.current) setStreamError("已停止（会话尚未创建，草稿已恢复）");
      return;
    }
    const updater = finalizeAssistant(run, rawMessage, "stopped", { reason: reason || "已停止" });
    replaceAssistant(run, updater);
  };

  const scheduleAbort = (run: ActiveRun) => {
    if (run.abortTimer) clearTimeout(run.abortTimer);
    // 终态事件已收到：稍后主动断开连接，避免服务端忘关流导致 busy 卡住。
    run.abortTimer = setTimeout(() => {
      try {
        run.controller.abort();
      } catch {
        /* ignore */
      }
    }, 300);
  };

  const requestStop = (run: ActiveRun) => {
    const sid = run.sessionId;
    if (!sid) return;
    stopSession(sid)
      .then((r) => {
        if (r && r.active === false && run.stopping && !run.terminal) {
          if (run.abortTimer) clearTimeout(run.abortTimer);
          run.abortTimer = setTimeout(() => {
            try {
              run.controller.abort();
            } catch {
              /* ignore */
            }
          }, 500);
        }
      })
      .catch(() => {
        /* 停止接口失败：由超时 abort 兜底 */
      });
  };

  /* ---------------- 事件处理 ---------------- */

  const handleEvent = (run: ActiveRun, ev: ChatStreamEvent) => {
    if (run.cancelled || !mountedRef.current) return;
    switch (ev.type) {
      case "session": {
        const s = ev.session;
        const sid = (s && s.id) || run.sessionId || "";
        if (!sid) break;
        const hadSession = run.sessionId !== "";
        run.sessionId = sid;
        run.runId = ev.run_id || run.runId;
        viewSidRef.current = sid;
        // 用户消息 id
        if (ev.user_message_id !== undefined && run.userTempId) {
          run.userRealId = ev.user_message_id;
          const uid = ev.user_message_id;
          setMessages((prev) => prev.map((m) => (idKey(m.id) === run.userTempId ? { ...m, id: uid, session_id: sid } : m)));
        }
        if (ev.assistant_message_id !== undefined) adoptAssistantId(run, ev.assistant_message_id);
        setMessages((prev) =>
          prev.map((m) => {
            const k = idKey(m.id);
            const hit =
              k === run.assistantTempId ||
              (run.assistantRealId !== undefined && k === idKey(run.assistantRealId)) ||
              (run.userTempId !== undefined && k === run.userTempId) ||
              (run.userRealId !== undefined && k === idKey(run.userRealId));
            return hit && m.session_id !== sid ? { ...m, session_id: sid } : m;
          }),
        );
        if (s) optsRef.current.onSessionEvent?.(s, { created: !hadSession, sessionId: sid });
        if (run.stopping) requestStop(run);
        break;
      }
      case "status": {
        const st = String(ev.status || "").toLowerCase();
        if (st === "done" || st === "stopped" || st === "error") {
          setPhase("");
          break;
        }
        let label = ev.phase || "";
        if (!label) {
          if (st === "running") label = "生成中";
          else if (st === "stopping") label = "正在停止";
          else if (st === "pending" || st === "queued") label = "排队中";
        }
        const extra = ev.message || "";
        setPhase([label, extra].filter(Boolean).join(" · "));
        break;
      }
      case "assistant.delta": {
        if (ev.message_id !== undefined) adoptAssistantId(run, ev.message_id);
        const delta = ev.delta || "";
        if (!delta) break;
        run.text += delta;
        patchAssistant(
          run,
          (m) => ({ ...m, content: m.content + delta, status: "streaming", run_id: run.runId || m.run_id }),
          ev.message_id,
        );
        break;
      }
      case "tool.start": {
        if (ev.message_id !== undefined) adoptAssistantId(run, ev.message_id);
        const incoming: ChatToolEvent = {
          call_id: ev.call_id || `call-${Date.now()}`,
          tool: ev.tool || "tool",
          args: ev.args,
          status: "running",
        };
        patchAssistant(run, (m) => ({ ...m, tool_events: mergeToolEvents(m.tool_events, incoming, true) }), ev.message_id);
        break;
      }
      case "tool.result": {
        if (ev.message_id !== undefined) adoptAssistantId(run, ev.message_id);
        const refs = Array.isArray(ev.refs) ? ev.refs.map(normalizeCitation) : undefined;
        const incoming: ChatToolEvent = {
          call_id: ev.call_id || `call-${Date.now()}`,
          tool: ev.tool || "",
          status: String(ev.status || "ok").toLowerCase() || "ok",
          result_excerpt: ev.result_excerpt,
          ms: ev.ms,
          ...(refs && refs.length ? { refs } : {}),
        };
        patchAssistant(run, (m) => ({ ...m, tool_events: mergeToolEvents(m.tool_events, incoming, false) }), ev.message_id);
        break;
      }
      case "citation": {
        if (ev.message_id !== undefined) adoptAssistantId(run, ev.message_id);
        const c = ev.citation;
        patchAssistant(
          run,
          (m) => {
            const existing = m.citations ?? [];
            if (existing.some((x) => x.kind === c.kind && x.ref === c.ref && idKey(x.target_id) === idKey(c.target_id))) return m;
            return { ...m, citations: [...existing, c] };
          },
          ev.message_id,
        );
        break;
      }
      case "action.proposed": {
        const p: ChatProposal = { ...ev.proposal };
        if (!p.session_id) p.session_id = run.sessionId || undefined;
        upsertProposal(p);
        break;
      }
      case "done": {
        if (run.terminal) break;
        run.terminal = true;
        run.runId = ev.run_id || run.runId;
        if (ev.message_id !== undefined) adoptAssistantId(run, ev.message_id);
        run.outcome = "ok";
        const updater = finalizeAssistant(run, ev.message ?? null, "done", {
          usage: ev.usage,
          model: ev.model,
          messageId: ev.message_id,
        });
        replaceAssistant(run, updater, ev.message_id);
        scheduleAbort(run);
        break;
      }
      case "stopped": {
        if (run.terminal) break;
        run.terminal = true;
        run.runId = ev.run_id || run.runId;
        if (ev.message_id !== undefined) adoptAssistantId(run, ev.message_id);
        finalizeStopped(run, ev.message ?? null, ev.reason);
        run.outcome = run.sessionId ? "stopped" : "restore";
        scheduleAbort(run);
        break;
      }
      case "error": {
        if (run.terminal) break;
        run.terminal = true;
        run.runId = ev.run_id || run.runId;
        if (ev.message_id !== undefined) adoptAssistantId(run, ev.message_id);
        const rawMsg = isObj(ev.raw.message) ? normalizeMessage(ev.raw.message) : null;
        const msg = ev.error || "对话生成失败";
        const hasContent = !!run.text || !!(rawMsg && rawMsg.content);
        markRunError(run, msg, ev.retryable, ev.message_id, rawMsg);
        run.outcome = run.sessionId && hasContent ? "ok" : "restore";
        scheduleAbort(run);
        break;
      }
      default:
        // ping / unknown：忽略
        break;
    }
  };

  /* ---------------- 运行 ---------------- */

  const runStream = async (body: ChatStreamRequest, run: ActiveRun): Promise<SendOutcome> => {
    activeRef.current = run;
    if (mountedRef.current) {
      setBusy(true);
      setStopping(false);
      setPhase("");
      setStreamError("");
    }
    let outcome: SendOutcome = "ok";
    try {
      await streamChat(body, {
        signal: run.controller.signal,
        onEvent: (ev) => handleEvent(run, ev),
      });
      if (run.cancelled) {
        outcome = "cancelled";
      } else if (run.terminal) {
        outcome = run.outcome ?? "ok";
      } else if (run.stopping) {
        finalizeStopped(run, null, "用户停止");
        outcome = run.sessionId ? "stopped" : "restore";
      } else {
        // 流被关闭却没有终态事件（代理断开 / 服务端异常）。
        const msg = "连接已结束，但未收到完成事件（done / stopped / error），请重试";
        markRunError(run, msg, true);
        outcome = run.sessionId ? (run.text ? "ok" : "restore") : "restore";
      }
    } catch (e) {
      if (run.cancelled) {
        outcome = "cancelled";
      } else if (run.terminal) {
        // 终态事件已处理；之后主动 abort 触发的 AbortError 忽略。
        outcome = run.outcome ?? "ok";
      } else if (isAbortError(e) || run.stopping) {
        finalizeStopped(run, null, "用户停止");
        outcome = run.sessionId ? "stopped" : "restore";
      } else {
        const msg = errorText(e, "对话请求失败");
        const retryable = e instanceof ApiError ? e.retryable : undefined;
        markRunError(run, msg, retryable);
        outcome = run.sessionId ? (run.text ? "ok" : "restore") : "restore";
      }
    } finally {
      clearRunTimers(run);
      if (activeRef.current === run) {
        activeRef.current = null;
        if (mountedRef.current) {
          setBusy(false);
          setStopping(false);
          setPhase("");
        }
      }
      if (outcome !== "cancelled") {
        optsRef.current.onFinished?.({ sessionId: run.sessionId, outcome });
        if (run.sessionId && viewSidRef.current === run.sessionId) {
          void refreshProposals(run.sessionId);
        }
      }
    }
    return outcome;
  };

  const cancelActive = (notifyServer = true) => {
    const run = activeRef.current;
    if (!run) return;
    activeRef.current = null;
    const wasTerminal = run.terminal;
    if (!wasTerminal) {
      run.cancelled = true;
      run.terminal = true;
      clearRunTimers(run);
      if (notifyServer && run.sessionId) {
        void stopSession(run.sessionId).catch(() => {
          /* 切换会话时尽力通知服务端停止 */
        });
      }
    }
    try {
      run.controller.abort();
    } catch {
      /* ignore */
    }
    if (mountedRef.current) {
      setBusy(false);
      setStopping(false);
      setPhase("");
    }
  };

  /* ---------------- 对外动作 ---------------- */

  /** 载入某会话的消息与提案；返回会话信息（用于刷新列表），失败时设置 streamError 并抛出。 */
  const load = async (sid: string): Promise<ChatSession | null> => {
    const seq = ++loadSeqRef.current;
    cancelActive(true);
    viewSidRef.current = sid;
    if (mountedRef.current) {
      setStreamError("");
      setPhase("");
      setStopping(false);
    }
    if (!sid) {
      if (mountedRef.current) setMessages([]);
      applyProposals([]);
      return null;
    }
    try {
      const r = await getMessages(sid);
      if (seq !== loadSeqRef.current || viewSidRef.current !== sid) {
        // 已被更新的 load / clear / 会话切换取代。
        return r.session ?? null;
      }
      if (mountedRef.current) setMessages(r.items);
      applyProposals(r.proposals);
      return r.session ?? null;
    } catch (e) {
      if (seq === loadSeqRef.current && viewSidRef.current === sid && mountedRef.current) {
        setMessages([]);
        applyProposals([]);
        setStreamError(errorText(e, "读取会话消息失败"));
      }
      throw e;
    }
  };

  /** 回到“未选择会话”状态（新建对话）。会取消当前流并尽力停止服务端运行。 */
  const clear = () => {
    loadSeqRef.current += 1;
    viewSidRef.current = "";
    cancelActive(true);
    if (mountedRef.current) {
      setMessages([]);
      setStreamError("");
      setPhase("");
      setStopping(false);
      setBusy(false);
    }
    applyProposals([]);
  };

  const send = async (text: string, params: SendParams = {}, sendOpts: { dropFromId?: string | number } = {}): Promise<SendResult> => {
    const content = String(text ?? "").trim();
    const fallbackSid = params.sessionId || "";
    if (!content) return { outcome: "ok", sessionId: fallbackSid };
    if (activeRef.current) return { outcome: "busy", sessionId: fallbackSid };
    const seq = ++seqRef.current;
    const userTempId = `local-user-${seq}`;
    const assistantTempId = `local-assistant-${seq}`;
    const now = new Date().toISOString();
    const sid = fallbackSid;
    const newUser: ChatMessage = {
      id: userTempId,
      session_id: sid,
      role: "user",
      content,
      status: "done",
      created_at: now,
      local: true,
    };
    const newAssistant: ChatMessage = {
      id: assistantTempId,
      session_id: sid,
      role: "assistant",
      content: "",
      status: "streaming",
      created_at: now,
      tool_events: [],
      citations: [],
      local: true,
    };
    if (mountedRef.current) {
      setMessages((prev) => {
        let base = prev;
        if (sendOpts.dropFromId !== undefined) {
          const idx = prev.findIndex((m) => idKey(m.id) === idKey(sendOpts.dropFromId));
          if (idx >= 0) base = prev.slice(0, idx);
        }
        return [...base, newUser, newAssistant];
      });
      setStreamError("");
      setPhase("");
    }
    const run: ActiveRun = {
      controller: new AbortController(),
      sessionId: sid,
      assistantTempId,
      userTempId,
      runId: "",
      text: "",
      terminal: false,
      cancelled: false,
      stopping: false,
      stopTimer: null,
      abortTimer: null,
      outcome: null,
      fromRegenerate: false,
    };
    const body: ChatStreamRequest = { message: content };
    if (sid) body.session_id = sid;
    if (params.taskId) body.task_id = params.taskId;
    if (params.findingId !== undefined && params.findingId !== null && params.findingId !== "") body.finding_id = params.findingId;
    if (params.mode) body.mode = params.mode;
    const outcome = await runStream(body, run);
    return { outcome, sessionId: run.sessionId || fallbackSid };
  };

  /**
   * 重新生成 / 重试某条 assistant 消息：以它前一条 user 内容为 message，并带上
   * regenerate_message_id；若目标 assistant 从未落库（本地错误占位），则丢弃这轮本地消息后重发。
   */
  const regenerate = async (targetId: string | number, params: SendParams = {}): Promise<SendResult> => {
    const fallbackSid = params.sessionId || "";
    if (activeRef.current) return { outcome: "busy", sessionId: fallbackSid };
    const list = messagesRef.current;
    const idx = list.findIndex((m) => idKey(m.id) === idKey(targetId));
    if (idx < 0) return { outcome: "ok", sessionId: fallbackSid };
    const target = list[idx];
    if (target.role !== "assistant") return { outcome: "ok", sessionId: fallbackSid };
    let uIdx = idx - 1;
    while (uIdx >= 0 && list[uIdx].role !== "user") uIdx -= 1;
    if (uIdx < 0) return { outcome: "ok", sessionId: fallbackSid };
    const prevUser = list[uIdx];
    const targetIsLocal = typeof target.id === "string" && target.id.startsWith("local-");
    if (targetIsLocal) {
      return send(prevUser.content, params, { dropFromId: prevUser.id });
    }
    const sid = params.sessionId || target.session_id || prevUser.session_id || "";
    if (!sid) {
      return send(prevUser.content, params, { dropFromId: prevUser.id });
    }
    const seq = ++seqRef.current;
    const assistantTempId = `local-assistant-${seq}`;
    const now = new Date().toISOString();
    const newAssistant: ChatMessage = {
      id: assistantTempId,
      session_id: sid,
      role: "assistant",
      content: "",
      status: "streaming",
      created_at: now,
      tool_events: [],
      citations: [],
      local: true,
    };
    if (mountedRef.current) {
      setMessages((prev) => {
        const i = prev.findIndex((m) => idKey(m.id) === idKey(targetId));
        if (i < 0) return [...prev, newAssistant];
        return [...prev.slice(0, i), newAssistant];
      });
      setStreamError("");
      setPhase("");
    }
    const run: ActiveRun = {
      controller: new AbortController(),
      sessionId: sid,
      assistantTempId,
      runId: "",
      text: "",
      terminal: false,
      cancelled: false,
      stopping: false,
      stopTimer: null,
      abortTimer: null,
      outcome: null,
      fromRegenerate: true,
    };
    const body: ChatStreamRequest = { message: prevUser.content, regenerate_message_id: target.id, session_id: sid };
    if (params.taskId) body.task_id = params.taskId;
    if (params.findingId !== undefined && params.findingId !== null && params.findingId !== "") body.finding_id = params.findingId;
    if (params.mode) body.mode = params.mode;
    const outcome = await runStream(body, run);
    return { outcome, sessionId: run.sessionId || sid };
  };

  /** 停止生成：通知服务端停止并等待 stopped 事件；2.6s 未到达则本地 abort 并以已收内容收尾。 */
  const stop = async (): Promise<void> => {
    const run = activeRef.current;
    if (!run || run.terminal) return;
    run.stopping = true;
    if (mountedRef.current) {
      setStopping(true);
      setPhase("正在停止…");
    }
    if (run.stopTimer) clearTimeout(run.stopTimer);
    run.stopTimer = setTimeout(() => {
      try {
        run.controller.abort();
      } catch {
        /* ignore */
      }
    }, 2600);
    requestStop(run);
  };

  return {
    messages,
    proposals,
    busy,
    stopping,
    phase,
    streamError,
    load,
    clear,
    send,
    regenerate,
    retry: regenerate,
    stop,
    confirm,
    reject,
  };
}

export type ChatRunController = ReturnType<typeof useChatRun>;
