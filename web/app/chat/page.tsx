"use client";
/**
 * 对话页（Chat v2）：左侧会话管理 + 右侧流式对话 + 提案确认区 + 引用证据抽屉。
 *
 * - SSE 流式（assistant.delta / tool.start / tool.result / citation / action.proposed / done / stopped / error）。
 * - 停止、重新生成、失败重试、草稿按会话保留并支持失败恢复。
 * - 创建任务 / 控制任务等副作用只通过提案卡片二次确认后执行（不静默执行）。
 * - 无会话时首次发送自动创建；保留 ?task= 查询参数（列表过滤 + 新会话关联任务）。
 * - 兼容旧接口：历史消息只有 tool_calls 时也会渲染成工具卡片。
 */
import { Suspense, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { useSearchParams } from "next/navigation";
import { Card, Empty, Icon, absTime, relTime, useToast } from "@/components/ui";
import { deleteSession, errorText, listSessions, renameSession } from "@/lib/chat-api";
import { mergeSession, type ChatCitation, type ChatMessage, type ChatProposal, type ChatSession } from "@/lib/chat-types";
import ChatComposer from "@/components/chat/ChatComposer";
import ChatThread from "@/components/chat/ChatThread";
import CitationDetailCard from "@/components/chat/CitationDetailCard";
import ProposalList from "@/components/chat/ProposalList";
import { useChatRun, type SendParams } from "@/components/chat/useChatRun";
import { moveDraftValue, useDraft, writeDraftValue } from "@/components/chat/useDraft";

const QUICK_GLOBAL = [
  "现在有哪些任务？进度怎么样",
  "帮我测一下 http://127.0.0.1:8099 这个站点的入口",
  "把刚才任务的复盘经验记下来",
];

const QUICK_TASK = [
  "总结当前任务的进展和关键发现",
  "接下来最值得验证的方向是什么？",
  "帮我梳理还没闭环的漏洞和证据缺口",
];

const SMALL_BTN = { padding: "4px 8px", fontSize: 11, height: 26, borderRadius: 7 } as const;

function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, Math.max(0, max - 1)) + "…" : s;
}

function sortSessions(list: ChatSession[]): ChatSession[] {
  return list.slice().sort((a, b) => {
    const ta = Date.parse(a.updated_at ?? a.created_at ?? "");
    const tb = Date.parse(b.updated_at ?? b.created_at ?? "");
    return (Number.isFinite(tb) ? tb : 0) - (Number.isFinite(ta) ? ta : 0);
  });
}

function sessionBadge(s: ChatSession): string | null {
  if (s.mode === "action") return "行动";
  if (s.mode === "read") return "只读";
  return null;
}

function ChatPage({ taskId }: { taskId: string }) {
  const toast = useToast();

  const [sessions, setSessions] = useState<ChatSession[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [sessionsError, setSessionsError] = useState("");
  const [sid, setSid] = useState("");
  const [citation, setCitation] = useState<ChatCitation | null>(null);
  const [notice, setNotice] = useState("");
  const [editingSid, setEditingSid] = useState("");
  const [editTitle, setEditTitle] = useState("");
  const [renameBusy, setRenameBusy] = useState(false);
  const [confirmDeleteSid, setConfirmDeleteSid] = useState("");
  const [deleteBusy, setDeleteBusy] = useState(false);

  const newKey = `chat:new:${taskId || "_"}`;
  const draftKey = sid ? `chat:${sid}` : newKey;
  const draft = useDraft(draftKey);

  const sidRef = useRef(sid);
  sidRef.current = sid;
  const draftKeyRef = useRef(draftKey);
  draftKeyRef.current = draftKey;
  const draftValRef = useRef(draft.value);
  draftValRef.current = draft.value;
  const sessionsRef = useRef(sessions);
  sessionsRef.current = sessions;
  const mountedRef = useRef(true);
  const loadSeqRef = useRef(0);

  const upsertSession = (s: ChatSession | null | undefined) => {
    if (!s || !s.id) return;
    setSessions((prev) => {
      const idx = prev.findIndex((x) => x.id === s.id);
      if (idx >= 0) return prev.map((x, i) => (i === idx ? mergeSession(x, s) : x));
      return [s, ...prev];
    });
  };

  const refreshSessions = async () => {
    try {
      const items = sortSessions(await listSessions(taskId ? { task_id: taskId } : undefined));
      if (!mountedRef.current) return;
      setSessions((prev) => {
        const cur = prev.find((x) => x.id === sidRef.current);
        // 保留刚创建、列表尚未收录的当前会话；其余以服务端为准。
        if (cur && !items.some((x) => x.id === cur.id)) return [cur, ...items];
        return items;
      });
    } catch {
      /* 刷新失败保留当前列表 */
    }
  };

  const run = useChatRun({
    onSessionEvent: (s) => {
      if (!mountedRef.current) return;
      upsertSession(s);
      // 无会话时首次发送：会话事件到达后选中新会话（不重新 load，避免打断当前流）。
      setSid((prev) => prev || s.id);
    },
    onFinished: () => {
      void refreshSessions();
    },
    onError: (msg) => {
      toast.push("err", msg);
    },
  });

  /* ---------------- 会话操作 ---------------- */

  const openSession = (id: string) => {
    if (!id) return;
    setSid(id);
    setCitation(null);
    setNotice("");
    setEditingSid("");
    setConfirmDeleteSid("");
    run
      .load(id)
      .then((session) => {
        // 以服务端会话元信息为准（模式 / 标题等）
        if (session && mountedRef.current) upsertSession(session);
      })
      .catch(() => {
        toast.push("err", "读取会话消息失败");
      });
  };

  const selectSession = (id: string) => {
    if (!id || id === sidRef.current) return;
    openSession(id);
  };

  const startNew = () => {
    run.clear();
    setSid("");
    setCitation(null);
    setNotice("");
    setEditingSid("");
    setConfirmDeleteSid("");
  };

  const loadInitial = async () => {
    const seq = ++loadSeqRef.current;
    setSessionsLoading(true);
    setSessionsError("");
    try {
      const items = sortSessions(await listSessions(taskId ? { task_id: taskId } : undefined));
      if (!mountedRef.current || seq !== loadSeqRef.current) return;
      setSessions(items);
      setSessionsLoading(false);
      if (items.length) {
        openSession(items[0].id);
      } else {
        setSid("");
        run.clear();
      }
    } catch (e) {
      if (!mountedRef.current || seq !== loadSeqRef.current) return;
      setSessionsLoading(false);
      setSessionsError(errorText(e, "读取会话列表失败"));
      // 列表失败也允许开新对话：首次发送由流接口自动创建会话。
      setSid("");
      run.clear();
    }
  };

  const beginRename = (s: ChatSession) => {
    setEditingSid(s.id);
    setEditTitle(s.title || "");
    setConfirmDeleteSid("");
  };

  const cancelRename = () => {
    setEditingSid("");
    setEditTitle("");
  };

  const saveRename = async (s: ChatSession) => {
    if (renameBusy) return;
    const title = editTitle.trim();
    if (!title) {
      toast.push("err", "会话标题不能为空");
      return;
    }
    if ((s.title || "") === title) {
      cancelRename();
      return;
    }
    setRenameBusy(true);
    try {
      const updated = await renameSession(s.id, title);
      if (!mountedRef.current) return;
      upsertSession(mergeSession(s, { ...updated, title: updated.title || title }));
      setEditingSid("");
      setEditTitle("");
      toast.push("ok", "会话已重命名");
    } catch (e) {
      toast.push("err", errorText(e, "重命名失败"));
    } finally {
      if (mountedRef.current) setRenameBusy(false);
    }
  };

  const askDelete = (s: ChatSession) => {
    setConfirmDeleteSid(s.id);
    setEditingSid("");
  };

  const doDelete = async (s: ChatSession) => {
    if (deleteBusy) return;
    setDeleteBusy(true);
    try {
      await deleteSession(s.id);
      if (!mountedRef.current) return;
      const rest = sessionsRef.current.filter((x) => x.id !== s.id);
      setSessions(rest);
      setConfirmDeleteSid("");
      setEditingSid("");
      toast.push("ok", "会话已删除");
      if (s.id === sidRef.current) {
        // 删除当前会话：清理流与草稿槽选择，并切到剩余最近会话（或新对话）。
        run.clear();
        setSid("");
        setCitation(null);
        setNotice("");
        if (rest.length) openSession(rest[0].id);
      }
    } catch (e) {
      toast.push("err", errorText(e, "删除会话失败"));
    } finally {
      if (mountedRef.current) setDeleteBusy(false);
    }
  };

  /* ---------------- 发送 / 草稿恢复 / 重新生成 ---------------- */

  const sendParams = (): SendParams => {
    const cur = sessionsRef.current.find((x) => x.id === sidRef.current);
    return {
      sessionId: sidRef.current || undefined,
      taskId: cur?.task_id || taskId || undefined,
      findingId: cur?.finding_id ?? undefined,
      mode: cur?.mode || "chat",
    };
  };

  const onDraftChange = (v: string) => {
    draft.setValue(v);
    draftValRef.current = v;
    if (notice) setNotice("");
  };

  /** 发送失败后把文本放回草稿；输入框已有新内容时不覆盖。 */
  const putBackDraft = (text: string, keyAtSend: string, sessionId: string): boolean => {
    if (draftValRef.current.trim()) return false;
    const targetKey = sessionId ? `chat:${sessionId}` : keyAtSend;
    if (targetKey === draftKeyRef.current) {
      draft.setValue(text);
      draftValRef.current = text;
    } else {
      // 会话刚创建、sid 尚未切换完成：写入目标会话草稿槽，等 key 切换后自动载入。
      writeDraftValue(targetKey, text);
    }
    return true;
  };

  const submit = async (explicit?: string) => {
    const fromComposer = explicit === undefined;
    const text = (fromComposer ? draftValRef.current : explicit || "").trim();
    if (!text || run.busy) return;
    const keyAtSend = draftKeyRef.current;
    setNotice("");
    if (fromComposer) {
      draft.setValue("");
      draftValRef.current = "";
    }
    const res = await run.send(text, sendParams());
    if (!mountedRef.current) return;
    // 快捷 prompt 不会清空草稿：若首条消息创建了新会话，把未发送的草稿迁到新会话槽。
    if (!fromComposer && res.sessionId && keyAtSend === newKey && draftKeyRef.current !== keyAtSend) {
      const targetKey = `chat:${res.sessionId}`;
      const carried = moveDraftValue(keyAtSend, targetKey);
      if (carried && draftKeyRef.current === targetKey && !draftValRef.current.trim()) {
        draft.setValue(carried);
        draftValRef.current = carried;
      }
    }
    if (res.outcome === "busy") {
      if (fromComposer) {
        putBackDraft(text, keyAtSend, res.sessionId);
        setNotice("正在生成回复，草稿已保留，请稍候再发送。");
      }
      return;
    }
    if (res.outcome === "restore" && fromComposer) {
      const ok = putBackDraft(text, keyAtSend, res.sessionId);
      setNotice(ok ? "上一条发送失败，草稿已恢复，可修改后重试。" : "上一条发送失败；输入框已有新内容，未覆盖草稿。");
    }
  };

  const handleRegenerate = async (message: ChatMessage) => {
    if (run.busy) return;
    setNotice("");
    const res = await run.regenerate(message.id, sendParams());
    if (!mountedRef.current) return;
    if (res.outcome === "busy") setNotice("正在生成回复，请稍候再试。");
    else if (res.outcome === "restore") setNotice("重新生成失败，可点击“重试”或稍后再试。");
  };

  /* ---------------- 提案 ---------------- */

  const handleConfirmProposal = async (p: ChatProposal) => {
    const updated = await run.confirm(p.id);
    if (!mountedRef.current) return;
    toast.push("ok", "已写回主任务");
    // 供父级/后续扩展：控制任务、创建任务后只刷新会话列表；任务/漏洞页面自身轮询/重载。
    void updated;
    void refreshSessions();
  };

  const handleRejectProposal = async (p: ChatProposal) => {
    await run.reject(p.id);
    if (!mountedRef.current) return;
    toast.push("info", "已拒绝该提案，未写回主任务");
    void refreshSessions();
  };

  /* ---------------- 生命周期 ---------------- */

  useEffect(() => {
    mountedRef.current = true;
    loadSeqRef.current += 1;
    // task 查询参数变化：重置并重新加载该任务的会话。
    run.clear();
    setSessions([]);
    setSid("");
    setSessionsError("");
    setEditingSid("");
    setConfirmDeleteSid("");
    setCitation(null);
    setNotice("");
    void loadInitial();
    return () => {
      mountedRef.current = false;
      loadSeqRef.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [taskId]);

  // 引用抽屉：Esc 关闭。
  useEffect(() => {
    if (!citation) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") setCitation(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [citation]);

  /* ---------------- 渲染 ---------------- */

  const activeSession = sessions.find((s) => s.id === sid) || null;
  const readOnlyProposals = activeSession?.mode === "read";
  const quick = taskId ? QUICK_TASK : QUICK_GLOBAL;
  const sessionPending = (id: string): number => {
    if (id !== sid) return 0;
    return run.proposals.filter((p) => String(p.status || "pending").toLowerCase() === "pending").length;
  };

  return (
    <div className="chat-page">
      <div className="page-head">
        <div>
          <h1>对话</h1>
          <div className="sub">
            直接说需求就能建任务、查进度、暂停恢复；会写回主任务的动作先由你确认。
            {taskId ? `（当前聚焦任务 ${taskId}）` : ""}
          </div>
        </div>
        <div className="spacer" />
        <button type="button" className="primary" onClick={startNew} title="新对话（发送首条消息时自动创建会话）">
          <Icon name="plus" size={15} /> 新对话
        </button>
      </div>

      <div className="chat-wrap">
        {/* ---------- 左侧：会话列表 ---------- */}
        <Card
          title="会话"
          className="scroll-y chat-sessions-card"
          extra={
            <button
              type="button"
              className="ghost"
              onClick={startNew}
              title="新对话（发送首条消息时自动创建会话）"
              style={{ padding: "4px 8px", fontSize: 11.5, height: "auto", borderRadius: 8 }}
            >
              <Icon name="plus" size={12} /> 新建
            </button>
          }
        >
          {taskId ? (
            <div className="muted" style={{ fontSize: 11, marginBottom: 8, lineHeight: 1.55, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
              <span>
                仅显示任务 <span className="mono">{taskId}</span> 的会话
              </span>
              <a href="/chat/" style={{ color: "var(--accent)", textDecoration: "underline" }}>
                查看全部
              </a>
            </div>
          ) : null}

          {sessionsError ? (
            <div
              role="alert"
              style={{
                border: "1px solid var(--bad)",
                background: "var(--bad-soft)",
                color: "var(--bad)",
                borderRadius: 9,
                padding: "7px 9px",
                fontSize: 11.5,
                lineHeight: 1.55,
                marginBottom: 8,
                display: "grid",
                gap: 6,
              }}
            >
              <span style={{ overflowWrap: "anywhere" }}>{sessionsError}</span>
              <div>
                <button type="button" className="ghost" onClick={() => void loadInitial()} style={{ ...SMALL_BTN }}>
                  <Icon name="refresh" size={11} /> 重试
                </button>
              </div>
            </div>
          ) : null}

          {sessionsLoading && sessions.length === 0 ? (
            <div style={{ display: "grid", gap: 8 }}>
              <div className="skeleton" style={{ height: 46 }} />
              <div className="skeleton" style={{ height: 46 }} />
              <div className="skeleton" style={{ height: 46 }} />
            </div>
          ) : null}

          {!sessionsLoading && sessions.length === 0 ? (
            <div className="muted" style={{ fontSize: 12, lineHeight: 1.65 }}>
              {taskId ? "该任务还没有会话。点「新建」开始，发送首条消息时自动创建。" : "还没有会话。点「新建」开始，发送首条消息时自动创建。"}
            </div>
          ) : null}

          <div className="chat-sessions" style={{ marginTop: 2 }}>
            {sessions.map((s) => {
              const active = s.id === sid;
              const badge = sessionBadge(s);
              const pending = sessionPending(s.id);
              return (
                <div
                  key={s.id}
                  className={`chat-session ${active ? "active" : ""}`}
                  style={{ padding: "7px 9px", display: "grid", gap: 4, minWidth: 0 }}
                >
                  {editingSid === s.id ? (
                    <div style={{ display: "grid", gap: 5, minWidth: 0 }}>
                      <input
                        autoFocus
                        value={editTitle}
                        onChange={(e) => setEditTitle(e.target.value)}
                        onKeyDown={(e: KeyboardEvent<HTMLInputElement>) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            void saveRename(s);
                          } else if (e.key === "Escape") {
                            e.preventDefault();
                            cancelRename();
                          }
                        }}
                        maxLength={120}
                        placeholder="会话标题"
                        aria-label="会话标题"
                        style={{ padding: "5px 7px", fontSize: 12, height: 30, borderRadius: 7 }}
                      />
                      <div style={{ display: "flex", gap: 5 }}>
                        <button type="button" className="primary" onClick={() => void saveRename(s)} disabled={renameBusy} style={SMALL_BTN}>
                          {renameBusy ? "保存中…" : "保存"}
                        </button>
                        <button type="button" className="ghost" onClick={cancelRename} disabled={renameBusy} style={SMALL_BTN}>
                          取消
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div style={{ display: "flex", alignItems: "flex-start", gap: 3, minWidth: 0 }}>
                      <div
                        role="button"
                        tabIndex={0}
                        aria-current={active ? "true" : undefined}
                        title={s.title || "新对话"}
                        onClick={() => selectSession(s.id)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            selectSession(s.id);
                          }
                        }}
                        style={{ flex: 1, minWidth: 0, cursor: "pointer", outline: "none", padding: "1px 0" }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                          <span
                            style={{
                              fontWeight: 550,
                              fontSize: 12.5,
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              minWidth: 0,
                              flex: 0,
                            }}
                          >
                            {s.title || "新对话"}
                          </span>
                          {pending > 0 ? (
                            <span className="chip chip-warn" style={{ fontSize: 9.5, padding: "0 5px", flexShrink: 0 }} title="有提案等待你确认">
                              {pending} 待确认
                            </span>
                          ) : null}
                        </div>
                        <div
                          className="muted"
                          style={{ fontSize: 10.5, display: "flex", gap: 6, flexWrap: "wrap", marginTop: 2, alignItems: "center", lineHeight: 1.5 }}
                        >
                          <span title={absTime(s.updated_at || s.created_at)}>{relTime(s.updated_at || s.created_at)}</span>
                          <span>{typeof s.messages === "number" ? `${s.messages} 条` : "— 条"}</span>
                          {s.finding_id !== undefined && s.finding_id !== null && s.finding_id !== "" ? (
                            <span style={{ color: "var(--brand-strong, var(--accent))" }} title="漏洞旁路会话">
                              旁路
                            </span>
                          ) : null}
                          {badge ? (
                            <span style={s.mode === "action" ? { color: "var(--warn)" } : undefined} title={s.mode === "action" ? "旁路行动会话（写回需提案确认）" : "旁路只读会话"}>
                              {badge}
                            </span>
                          ) : null}
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: 1, flexShrink: 0 }}>
                        <button
                          type="button"
                          className="ghost icon"
                          title="重命名会话"
                          aria-label={`重命名会话 ${s.title || "新对话"}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            beginRename(s);
                          }}
                          style={{ width: 24, height: 24, padding: 0, borderRadius: 6 }}
                        >
                          <Icon name="file" size={12} />
                        </button>
                        <button
                          type="button"
                          className="ghost icon"
                          title="删除会话"
                          aria-label={`删除会话 ${s.title || "新对话"}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            askDelete(s);
                          }}
                          style={{ width: 24, height: 24, padding: 0, borderRadius: 6 }}
                        >
                          <Icon name="x" size={12} />
                        </button>
                      </div>
                    </div>
                  )}

                  {confirmDeleteSid === s.id && editingSid !== s.id ? (
                    <div style={{ display: "grid", gap: 5, borderTop: "1px dashed var(--line)", paddingTop: 5 }}>
                      <div style={{ fontSize: 11, color: "var(--bad)", lineHeight: 1.5, overflowWrap: "anywhere" }}>
                        删除会话「{truncate(s.title || "新对话", 22)}」？消息将一并删除，不可恢复；进行中的生成会被停止。
                      </div>
                      <div style={{ display: "flex", gap: 5 }}>
                        <button type="button" className="danger" onClick={() => void doDelete(s)} disabled={deleteBusy} style={SMALL_BTN}>
                          {deleteBusy ? "删除中…" : "确认删除"}
                        </button>
                        <button type="button" className="ghost" onClick={() => setConfirmDeleteSid("")} disabled={deleteBusy} style={SMALL_BTN}>
                          取消
                        </button>
                      </div>
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        </Card>

        {/* ---------- 右侧：对话流 + 提案 + composer ---------- */}
        <Card className="chat-panel">
          <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap", marginBottom: 8, minWidth: 0 }}>
            <div
              style={{
                fontWeight: 650,
                fontSize: 13.5,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
                maxWidth: 260,
                minWidth: 0,
              }}
              title={activeSession?.title || (sid ? sid : undefined)}
            >
              {sid ? activeSession?.title || "对话" : "新对话"}
            </div>
            {activeSession?.task_id || taskId ? (
              <span className="chip" style={{ fontSize: 10.5 }} title="当前会话关联的任务">
                <Icon name="target" size={11} /> 任务 {activeSession?.task_id || taskId}
              </span>
            ) : null}
            {activeSession?.finding_id !== undefined && activeSession?.finding_id !== null && activeSession?.finding_id !== "" ? (
              <span className="chip" style={{ fontSize: 10.5 }} title="该会话来自漏洞详情的旁路助手">
                <Icon name="bug" size={11} /> 旁路 · 漏洞 #{String(activeSession.finding_id)}
              </span>
            ) : null}
            {activeSession?.mode === "read" ? (
              <span className="chip chip-warn" style={{ fontSize: 10.5 }} title="只读旁路会话：不会写入主任务">
                <Icon name="lock" size={11} /> 只读
              </span>
            ) : activeSession?.mode === "action" ? (
              <span className="chip chip-warn" style={{ fontSize: 10.5 }} title="行动旁路会话：写回主任务需在提案中再次确认">
                <Icon name="bolt" size={11} /> 行动
              </span>
            ) : null}
            <span style={{ flex: 1 }} />
            {sid && activeSession?.title ? (
              <button
                type="button"
                className="ghost"
                onClick={() => beginRename(activeSession)}
                style={{ padding: "4px 8px", fontSize: 11.5, height: "auto", borderRadius: 8 }}
                title="重命名当前会话"
              >
                <Icon name="file" size={12} /> 重命名
              </button>
            ) : null}
          </div>

          {readOnlyProposals ? (
            <div
              role="status"
              style={{
                display: "flex",
                alignItems: "center",
                gap: 7,
                flexWrap: "wrap",
                border: "1px solid var(--line)",
                background: "var(--surface-2)",
                borderRadius: 9,
                padding: "6px 9px",
                fontSize: 11.5,
                lineHeight: 1.55,
                color: "var(--text-2)",
                marginBottom: 6,
              }}
            >
              <Icon name="lock" size={13} />
              <span style={{ flex: 1, minWidth: 160 }}>
                只读旁路会话：不会写入主任务，提案区不显示写回按钮；如需行动，请在漏洞详情里开启行动模式并二次确认。
              </span>
            </div>
          ) : null}

          <ChatThread
            messages={run.messages}
            busy={run.busy}
            stopping={run.stopping}
            phase={run.phase}
            streamError={run.streamError}
            conversationKey={`${sid || "new"}:${taskId}`}
            onCitation={(c) => setCitation(c)}
            onRegenerate={(m) => {
              void handleRegenerate(m);
            }}
            onRetry={(m) => {
              void handleRegenerate(m);
            }}
            onRetryStream={
              sid
                ? () => {
                    void run.load(sid).catch(() => {
                      toast.push("err", "读取会话消息失败");
                    });
                  }
                : undefined
            }
            emptyState={
              <Empty
                icon="chat"
                title={taskId ? "关于这个任务，想了解什么？" : "需要我做什么？"}
                hint={
                  taskId
                    ? "可以让我总结进展、分析证据缺口，或继续给这个任务补充方向；新建会话会默认关联当前任务。"
                    : "例如：帮我测一下某个站点；或者问现在有什么任务在跑。给「目标 + 授权范围」我就会建任务；会写回主任务的动作都会先让你确认。"
                }
                action={
                  <div className="row wrap" style={{ gap: 8, justifyContent: "center" }}>
                    {quick.map((q) => (
                      <button
                        key={q}
                        type="button"
                        className="ghost"
                        disabled={run.busy}
                        onClick={() => {
                          void submit(q);
                        }}
                        style={{ fontSize: 12, padding: "6px 10px", height: "auto", textAlign: "left", whiteSpace: "normal", lineHeight: 1.5 }}
                      >
                        {q}
                      </button>
                    ))}
                  </div>
                }
              />
            }
            style={{ flex: 1, minHeight: 0 }}
            ariaLabel="对话消息"
          />

          <ProposalList
            proposals={run.proposals}
            readOnly={readOnlyProposals}
            onConfirm={readOnlyProposals ? undefined : handleConfirmProposal}
            onReject={readOnlyProposals ? undefined : handleRejectProposal}
            maxPendingHeight={230}
            historyLabel="已处理提案"
          />

          <ChatComposer
            value={draft.value}
            onChange={onDraftChange}
            onSend={() => {
              void submit();
            }}
            busy={run.busy}
            stopping={run.stopping}
            onStop={() => {
              void run.stop();
            }}
            notice={notice}
            placeholder={
              taskId
                ? "继续追问这个任务，或直接说新需求…（Enter 发送，Shift+Enter 换行）"
                : "说需求，或贴一个 URL…（Enter 发送，Shift+Enter 换行）"
            }
            hint="Enter 发送 · Shift+Enter 换行 · 只有你确认后的提案才会写回主任务"
            minHeight={44}
            maxHeight={180}
            ariaLabel="对话输入框"
          />
        </Card>
      </div>

      {/* 引用证据抽屉（主对话页；不覆盖左侧会话切换） */}
      {citation ? (
        <>
          <div className="drawer-mask" onClick={() => setCitation(null)} />
          <aside className="drawer" role="dialog" aria-modal="true" aria-label="引用详情" style={{ width: "min(560px, 96vw)" }}>
            <div className="drawer-head">
              <div>
                <div className="drawer-title">引用详情</div>
                <div className="drawer-sub">助手回复里的证据 / 任务 / 流量引用；漏洞类引用会读取漏洞摘要</div>
              </div>
              <button type="button" className="ghost icon" onClick={() => setCitation(null)} title="关闭" aria-label="关闭引用详情">
                <Icon name="x" size={16} />
              </button>
            </div>
            <div className="drawer-body">
              <CitationDetailCard citation={citation} />
            </div>
          </aside>
        </>
      ) : null}
    </div>
  );
}

function Inner() {
  const params = useSearchParams();
  const taskId = params?.get("task") || "";
  return <ChatPage taskId={taskId} />;
}

export default function ChatPageWrapper() {
  return (
    <Suspense fallback={<div className="skeleton" style={{ height: 200 }} />}>
      <Inner />
    </Suspense>
  );
}
