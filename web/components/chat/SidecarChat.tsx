"use client";
/**
 * SidecarChat：漏洞详情抽屉里的“追问 / 后续利用”旁路助手。
 *
 * - 会话按 finding_id 隔离；默认选中最近一个，没有则首次发送时由流接口自动创建（read 模式）。
 * - 只读 / 行动模式：切到行动必须先由用户点击「允许旁路探测」二次确认，然后
 *   PATCH /api/chat/sessions/{sid} {mode:'action', confirm:true}；切回只读不需要 confirm。
 * - 只读模式下不渲染任何提案确认/拒绝按钮；行动模式的写回仍需在提案卡片中再次确认。
 * - 引用 chips 点击后在会话内联展示引用详情（不叠加抽屉）。
 * - 复用 ChatThread / ChatComposer / ProposalList；草稿按会话保存在 localStorage。
 */
import { useEffect, useRef, useState, type CSSProperties } from "react";
import { Empty, Icon, parseTime, useToast } from "@/components/ui";
import { createSession, deleteSession, errorText, listSessions, renameSession, setSessionMode } from "@/lib/chat-api";
import { mergeSession, type ChatCitation, type ChatMessage, type ChatProposal, type ChatSession } from "@/lib/chat-types";
import ChatComposer from "./ChatComposer";
import ChatThread from "./ChatThread";
import CitationDetailCard from "./CitationDetailCard";
import ProposalList from "./ProposalList";
import { useChatRun, type SendParams } from "./useChatRun";
import { moveDraftValue, useDraft, writeDraftValue } from "./useDraft";

export interface SidecarChatProps {
  findingId: string | number;
  taskId: string;
  findingTitle?: string;
  /** 提案写回成功后回调（父级可据此刷新详情/列表）。 */
  onApplied?: (proposal: ChatProposal) => void;
  className?: string;
}

const SUGGESTIONS = [
  "这条漏洞的关键证据是什么？还有哪些没验证的点？",
  "下一步如何进一步利用 / 扩大影响？",
  "我接下来应该让主任务优先验证什么？",
];

const BAR_BTN: CSSProperties = { padding: "5px 8px", fontSize: 11.5, height: 30, gap: 4, borderRadius: 8, flexShrink: 0 };
const SMALL_BTN: CSSProperties = { padding: "5px 9px", fontSize: 11.5, height: 28, gap: 4, borderRadius: 8 };
const HINT_BANNER: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: 7,
  flexWrap: "wrap",
  borderRadius: 9,
  padding: "6px 9px",
  fontSize: 11.5,
  lineHeight: 1.55,
  color: "var(--text-2)",
  minWidth: 0,
};

function sortSessions(list: ChatSession[]): ChatSession[] {
  return list.slice().sort((a, b) => {
    const ta = parseTime(a.updated_at ?? a.created_at);
    const tb = parseTime(b.updated_at ?? b.created_at);
    return (Number.isNaN(tb) ? 0 : tb) - (Number.isNaN(ta) ? 0 : ta);
  });
}

function sessionLabel(s: ChatSession): string {
  const title = s.title || "新对话";
  const mode = s.mode === "action" ? " · 行动" : s.mode === "read" ? " · 只读" : "";
  const n = typeof s.messages === "number" ? ` · ${s.messages} 条` : "";
  return `${title}${mode}${n}`;
}

export default function SidecarChat({ findingId, taskId, findingTitle, onApplied, className = "" }: SidecarChatProps) {
  const toast = useToast();
  const fidKey = String(findingId);
  const newKey = `sidecar:${fidKey}:new`;
  const taskKey = taskId || "";

  const [sessions, setSessions] = useState<ChatSession[]>([]);
  const [sid, setSid] = useState("");
  const [mode, setMode] = useState<"read" | "action">("read");
  const [modeBusy, setModeBusy] = useState(false);
  const [pendingActionConfirm, setPendingActionConfirm] = useState(false);
  const [modeError, setModeError] = useState("");
  const [initialLoading, setInitialLoading] = useState(true);
  const [sessionsError, setSessionsError] = useState("");
  const [renaming, setRenaming] = useState(false);
  const [renameVal, setRenameVal] = useState("");
  const [renameBusy, setRenameBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [citation, setCitation] = useState<ChatCitation | null>(null);
  const [notice, setNotice] = useState("");

  const draftKey = sid ? `sidecar:${fidKey}:${sid}` : newKey;
  const draft = useDraft(draftKey);
  const sidRef = useRef(sid);
  sidRef.current = sid;
  const draftKeyRef = useRef(draftKey);
  draftKeyRef.current = draftKey;
  const draftValRef = useRef(draft.value);
  draftValRef.current = draft.value;
  const mountedRef = useRef(true);
  const loadSeqRef = useRef(0);
  const sessionsRef = useRef(sessions);
  sessionsRef.current = sessions;

  const upsertSession = (s: ChatSession | null | undefined) => {
    if (!s || !s.id) return;
    setSessions((prev) => {
      const idx = prev.findIndex((x) => x.id === s.id);
      if (idx >= 0) {
        const next = prev.map((x, i) => (i === idx ? mergeSession(x, s) : x));
        return sortSessions(next);
      }
      return sortSessions([s, ...prev]);
    });
  };

  const refreshSessions = async () => {
    try {
      const items = sortSessions(await listSessions({ finding_id: fidKey }));
      if (!mountedRef.current) return;
      setSessions((prev) => {
        const cur = prev.find((x) => x.id === sidRef.current);
        if (cur && !items.some((x) => x.id === cur.id)) return sortSessions([cur, ...items]);
        return items;
      });
    } catch {
      /* 保留当前列表 */
    }
  };

  const run = useChatRun({
    onSessionEvent: (s) => {
      if (!mountedRef.current) return;
      upsertSession(s);
      setSid((prev) => prev || s.id);
      if (s.mode === "action") setMode("action");
      else if (s.mode === "read") setMode("read");
    },
    onFinished: () => {
      void refreshSessions();
    },
    onError: (msg) => {
      toast.push("err", msg);
    },
  });

  /* ---------------- 会话切换 / 新建 / 重命名 / 删除 ---------------- */

  const openSession = (id: string, list: ChatSession[]) => {
    const s = list.find((x) => x.id === id);
    setSid(id);
    setMode(s?.mode === "action" ? "action" : "read");
    setCitation(null);
    setPendingActionConfirm(false);
    setModeError("");
    setRenaming(false);
    setConfirmDelete(false);
    setNotice("");
    run
      .load(id)
      .then((session) => {
        if (session && mountedRef.current) upsertSession(session);
      })
      .catch(() => {
        /* streamError 横幅已展示，另由 toast 提示 */
        toast.push("err", "读取旁路会话消息失败");
      });
  };

  const startNew = () => {
    run.clear();
    setSid("");
    setMode("read");
    setPendingActionConfirm(false);
    setModeError("");
    setRenaming(false);
    setConfirmDelete(false);
    setCitation(null);
    setNotice("");
  };

  const loadInitial = async (autoSelect = true) => {
    const seq = ++loadSeqRef.current;
    setInitialLoading(true);
    setSessionsError("");
    try {
      const items = sortSessions(await listSessions({ finding_id: fidKey }));
      if (!mountedRef.current || seq !== loadSeqRef.current) return;
      setSessions(items);
      setInitialLoading(false);
      if (autoSelect) {
        if (items.length) openSession(items[0].id, items);
        else startNew();
      }
    } catch (e) {
      if (!mountedRef.current || seq !== loadSeqRef.current) return;
      setInitialLoading(false);
      setSessionsError(errorText(e, "读取旁路会话失败"));
    }
  };

  useEffect(() => {
    mountedRef.current = true;
    loadSeqRef.current += 1;
    // finding 变化（理论上父级用 key 重新挂载）：重置全部状态。
    run.clear();
    setSessions([]);
    setSid("");
    setMode("read");
    setPendingActionConfirm(false);
    setModeError("");
    setRenaming(false);
    setConfirmDelete(false);
    setCitation(null);
    setNotice("");
    void loadInitial(true);
    return () => {
      mountedRef.current = false;
      loadSeqRef.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fidKey]);

  const selectSession = (value: string) => {
    if (value === sid) return;
    if (!value) {
      startNew();
      return;
    }
    openSession(value, sessionsRef.current);
  };

  const beginRename = () => {
    if (!sid) return;
    const cur = sessionsRef.current.find((x) => x.id === sid);
    setRenaming(true);
    setRenameVal(cur?.title || "");
    setConfirmDelete(false);
  };

  const cancelRename = () => {
    setRenaming(false);
    setRenameVal("");
  };

  const saveRename = async () => {
    if (!sid || renameBusy) return;
    const title = renameVal.trim();
    if (!title) {
      toast.push("err", "会话标题不能为空");
      return;
    }
    const cur = sessionsRef.current.find((x) => x.id === sid);
    if (cur && (cur.title || "") === title) {
      cancelRename();
      return;
    }
    setRenameBusy(true);
    try {
      const updated = await renameSession(sid, title);
      if (!mountedRef.current) return;
      upsertSession(mergeSession(cur ?? { id: sid }, { ...updated, title: updated.title || title }));
      setRenaming(false);
      setRenameVal("");
      toast.push("ok", "会话已重命名");
    } catch (e) {
      toast.push("err", errorText(e, "重命名失败"));
    } finally {
      if (mountedRef.current) setRenameBusy(false);
    }
  };

  const askDelete = () => {
    if (!sid) return;
    setConfirmDelete(true);
    setRenaming(false);
  };

  const doDelete = async () => {
    if (deleteBusy) return;
    const targetId = sid;
    if (!targetId) {
      setConfirmDelete(false);
      return;
    }
    setDeleteBusy(true);
    try {
      await deleteSession(targetId);
      if (!mountedRef.current) return;
      const rest = sessionsRef.current.filter((x) => x.id !== targetId);
      setSessions(rest);
      setConfirmDelete(false);
      toast.push("ok", "会话已删除");
      if (targetId === sidRef.current) {
        run.clear();
        setSid("");
        setMode("read");
        setCitation(null);
        setNotice("");
        setPendingActionConfirm(false);
        if (rest.length) {
          openSession(rest[0].id, rest);
        }
      }
    } catch (e) {
      toast.push("err", errorText(e, "删除会话失败"));
    } finally {
      if (mountedRef.current) setDeleteBusy(false);
    }
  };

  /* ---------------- 只读 / 行动模式 ---------------- */

  const beginAction = () => {
    if (run.busy || modeBusy || initialLoading) return;
    if (mode === "action") return;
    setModeError("");
    setPendingActionConfirm(true);
  };

  const cancelActionConfirm = () => {
    setPendingActionConfirm(false);
    setModeError("");
  };

  const confirmAction = async () => {
    if (modeBusy) return;
    setModeBusy(true);
    setModeError("");
    try {
      let targetSid = sidRef.current;
      if (!targetSid) {
        // 尚无会话：先以只读创建，再走 PATCH {mode:'action', confirm:true}，保证服务端见到显式确认。
        const oldKey = draftKeyRef.current;
        const created = await createSession({ task_id: taskKey || undefined, finding_id: findingId, mode: "read" });
        if (!created.id) throw new Error("服务端未返回会话 id");
        targetSid = created.id;
        // 新建会话会切换草稿槽：把当前输入（含尚未载入的新会话草稿）迁移过去，不丢草稿。
        const newSidKey = `sidecar:${fidKey}:${created.id}`;
        const carried = draftValRef.current.trim() ? draftValRef.current : moveDraftValue(newKey, newSidKey);
        if (carried) {
          writeDraftValue(newSidKey, carried);
          writeDraftValue(oldKey, "");
        }
        upsertSession(created);
        setSid(created.id);
      }
      const updated = await setSessionMode(targetSid, "action", true);
      if (!mountedRef.current) return;
      upsertSession(updated);
      if (updated.mode !== "action") {
        setMode("read");
        setModeError("服务端未确认行动模式，已保持只读。");
        toast.push("err", "服务端未确认行动模式，已保持只读");
        return;
      }
      setMode("action");
      setPendingActionConfirm(false);
      toast.push("ok", "已开启行动模式：写回主任务仍需在提案中再次确认");
    } catch (e) {
      if (mountedRef.current) {
        setModeError(errorText(e, "开启行动模式失败"));
        toast.push("err", errorText(e, "开启行动模式失败"));
      }
    } finally {
      if (mountedRef.current) setModeBusy(false);
    }
  };

  const disableAction = async () => {
    if (modeBusy || run.busy) return;
    setPendingActionConfirm(false);
    setModeError("");
    const targetSid = sidRef.current;
    if (!targetSid || mode !== "action") {
      setMode("read");
      return;
    }
    setModeBusy(true);
    try {
      const updated = await setSessionMode(targetSid, "read");
      if (!mountedRef.current) return;
      upsertSession(updated);
      if (updated.mode === "action") {
        setMode("action");
        setModeError("服务端仍处于行动模式，请稍后重试。");
        toast.push("err", "服务端未能切回只读模式");
        return;
      }
      setMode("read");
      setPendingActionConfirm(false);
      toast.push("ok", "已切回只读模式");
    } catch (e) {
      if (mountedRef.current) {
        setModeError(errorText(e, "切回只读模式失败"));
        toast.push("err", errorText(e, "切回只读模式失败"));
      }
    } finally {
      if (mountedRef.current) setModeBusy(false);
    }
  };

  /* ---------------- 发送 / 草稿恢复 / 重新生成 ---------------- */

  const sendParams = (): SendParams => {
    const cur = sessionsRef.current.find((x) => x.id === sidRef.current);
    return {
      sessionId: sidRef.current || undefined,
      taskId: taskKey || cur?.task_id || undefined,
      findingId,
      mode,
    };
  };

  const onDraftChange = (v: string) => {
    draft.setValue(v);
    draftValRef.current = v;
    if (notice) setNotice("");
  };

  /** 把发送失败的文本放回草稿；若用户已在输入框里写了新内容则不覆盖。 */
  const putBackDraft = (text: string, keyAtSend: string, sessionId: string): boolean => {
    if (draftValRef.current.trim()) return false;
    const targetKey = sessionId ? `sidecar:${fidKey}:${sessionId}` : keyAtSend;
    if (targetKey === draftKeyRef.current) {
      draft.setValue(text);
      draftValRef.current = text;
    } else {
      // 会话刚创建、key 尚未切换：写到目标会话的草稿槽，等 key 切换后自动载入。
      writeDraftValue(targetKey, text);
    }
    return true;
  };

  const submit = async (explicit?: string) => {
    const fromComposer = explicit === undefined;
    const text = (fromComposer ? draftValRef.current : explicit || "").trim();
    if (!text || initialLoading) return;
    if (run.busy) return;
    const keyAtSend = draftKeyRef.current;
    setNotice("");
    setCitation(null);
    if (fromComposer) {
      draft.setValue("");
      draftValRef.current = "";
    }
    const res = await run.send(text, sendParams());
    if (!mountedRef.current) return;
    // 快捷 prompt 不会清空草稿：若首条消息创建了新会话，把未发送的草稿迁到新会话槽。
    if (!fromComposer && res.sessionId && keyAtSend === newKey && draftKeyRef.current !== keyAtSend) {
      const targetKey = `sidecar:${fidKey}:${res.sessionId}`;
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
    setCitation(null);
    setNotice("");
    const res = await run.regenerate(message.id, sendParams());
    if (!mountedRef.current) return;
    if (res.outcome === "busy") setNotice("正在生成回复，请稍候再试。");
    else if (res.outcome === "restore") setNotice("重新生成失败，可点击“重试”或稍后再试。");
  };

  /* ---------------- 提案确认 / 拒绝（行动模式才可能触发） ---------------- */

  const handleConfirm = async (p: ChatProposal) => {
    const updated = await run.confirm(p.id);
    if (!mountedRef.current) return;
    toast.push("ok", "已写回主任务");
    onApplied?.(updated);
    void refreshSessions();
  };

  const handleReject = async (p: ChatProposal) => {
    await run.reject(p.id);
    if (!mountedRef.current) return;
    toast.push("info", "已拒绝该提案，未写回主任务");
    void refreshSessions();
  };

  const current = sessions.find((x) => x.id === sid);
  const actionLocked = mode !== "action";
  const composerHint =
    mode === "action"
      ? "行动模式：沿用任务 scope / 限流 / 安全围栏；写回主任务需在提案中再次确认"
      : "只读模式：不会写入主任务；需要旁路探测时请先切换到「行动」并二次确认";

  return (
    <div
      className={className}
      data-sidecar-mode={mode}
      style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, gap: 8, height: "100%" }}
    >
      {/* 漏洞上下文 */}
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: 11.5, minWidth: 0 }}>
        <span className="chip" style={{ fontSize: 10.5, flexShrink: 0 }}>
          <Icon name="bug" size={11} /> 漏洞 #{fidKey}
        </span>
        {findingTitle ? (
          <span
            className="muted"
            style={{ flex: 1, minWidth: 80, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
            title={findingTitle}
          >
            {findingTitle}
          </span>
        ) : (
          <span style={{ flex: 1 }} />
        )}
        <span className="muted" style={{ fontSize: 11, flexShrink: 0 }}>
          旁路助手 · 证据追问 / 后续利用
        </span>
      </div>

      {sessionsError && !sessions.length ? (
        <div
          role="alert"
          style={{
            border: "1px solid var(--bad)",
            background: "var(--bad-soft)",
            color: "var(--bad)",
            borderRadius: 9,
            padding: "7px 9px",
            fontSize: 11.5,
            display: "flex",
            alignItems: "center",
            gap: 8,
            flexWrap: "wrap",
          }}
        >
          <Icon name="x" size={12} />
          <span style={{ flex: 1, minWidth: 140 }}>读取旁路会话失败：{sessionsError}</span>
          <button type="button" className="ghost" onClick={() => void loadInitial(true)} style={SMALL_BTN}>
            <Icon name="refresh" size={11} /> 重试
          </button>
        </div>
      ) : null}

      {/* 会话切换 / 管理 + 模式开关 */}
      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", minWidth: 0 }}>
        <select
          value={sid}
          onChange={(e) => selectSession(e.target.value)}
          aria-label="切换旁路会话"
          title="切换该漏洞的旁路会话"
          disabled={initialLoading}
          style={{
            flex: "1 1 180px",
            minWidth: 120,
            width: "auto",
            maxWidth: 320,
            padding: "5px 8px",
            fontSize: 12,
            height: 30,
            borderRadius: 8,
          }}
        >
          {!sid ? <option value="">新会话（首次发送时创建）</option> : null}
          {sessions.map((s) => (
            <option key={s.id} value={s.id}>
              {sessionLabel(s)}
            </option>
          ))}
        </select>
        <button type="button" className="ghost" onClick={startNew} title="新建旁路会话（默认只读）" style={BAR_BTN}>
          <Icon name="plus" size={12} /> 新会话
        </button>
        <button type="button" className="ghost" onClick={beginRename} disabled={!sid || renameBusy} title="重命名当前会话" style={BAR_BTN}>
          <Icon name="file" size={12} /> 重命名
        </button>
        <button type="button" className="ghost" onClick={askDelete} disabled={!sid || deleteBusy} title="删除当前会话" style={BAR_BTN}>
          <Icon name="x" size={12} /> 删除
        </button>
        <div className="seg" role="group" aria-label="旁路模式" style={{ marginLeft: "auto" }}>
          <button
            type="button"
            className={mode === "read" ? "on" : ""}
            aria-pressed={mode === "read"}
            onClick={() => {
              if (mode === "action") void disableAction();
            }}
            disabled={modeBusy || run.busy || initialLoading}
            title="只读模式：只读取证据与任务信息，不写入主任务"
          >
            只读
          </button>
          <button
            type="button"
            className={mode === "action" ? "on" : ""}
            aria-pressed={mode === "action"}
            onClick={() => {
              if (mode !== "action") beginAction();
            }}
            disabled={modeBusy || run.busy || initialLoading}
            title="行动模式：需二次确认；写回主任务仍需在提案中确认"
          >
            行动
          </button>
        </div>
      </div>

      {/* 重命名 */}
      {renaming ? (
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <input
            autoFocus
            value={renameVal}
            onChange={(e) => setRenameVal(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                void saveRename();
              } else if (e.key === "Escape") {
                e.preventDefault();
                cancelRename();
              }
            }}
            maxLength={120}
            placeholder="会话标题"
            aria-label="会话标题"
            style={{ flex: 1, minWidth: 140, width: "auto", padding: "5px 8px", fontSize: 12, height: 30, borderRadius: 8 }}
          />
          <button type="button" className="primary" onClick={() => void saveRename()} disabled={renameBusy} style={SMALL_BTN}>
            {renameBusy ? "保存中…" : "保存"}
          </button>
          <button type="button" className="ghost" onClick={cancelRename} disabled={renameBusy} style={SMALL_BTN}>
            取消
          </button>
        </div>
      ) : null}

      {/* 删除确认 */}
      {confirmDelete ? (
        <div
          role="alertdialog"
          aria-label="确认删除会话"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            flexWrap: "wrap",
            border: "1px solid var(--bad)",
            background: "var(--bad-soft)",
            borderRadius: 9,
            padding: "6px 9px",
            fontSize: 11.5,
          }}
        >
          <span style={{ color: "var(--bad)", fontWeight: 600 }}>删除会话「{truncateText(current?.title || "新对话", 24)}」？</span>
          <span className="muted">消息记录将一并删除，不可恢复。进行中的生成会被停止。</span>
          <button type="button" className="danger" onClick={() => void doDelete()} disabled={deleteBusy} style={SMALL_BTN}>
            {deleteBusy ? "删除中…" : "确认删除"}
          </button>
          <button type="button" className="ghost" onClick={() => setConfirmDelete(false)} disabled={deleteBusy} style={SMALL_BTN}>
            取消
          </button>
        </div>
      ) : null}

      {/* 行动模式二次确认 / 模式说明横幅 */}
      {pendingActionConfirm ? (
        <div
          role="alertdialog"
          aria-label="开启行动模式确认"
          style={{
            border: "1px solid var(--warn)",
            background: "var(--warn-soft)",
            borderRadius: 10,
            padding: "10px 11px",
            display: "grid",
            gap: 8,
            minWidth: 0,
          }}
        >
          <div style={{ fontWeight: 650, fontSize: 12.5, color: "var(--warn)", display: "flex", alignItems: "center", gap: 6 }}>
            <Icon name="shield" size={13} /> 开启行动模式前请确认
          </div>
          <div style={{ fontSize: 12, lineHeight: 1.65, color: "var(--text)", overflowWrap: "anywhere" }}>
            行动模式下，旁路助手会沿用该任务的 <b>scope / 限流 / 安全围栏</b> 执行进一步探测与利用验证，不会绕过这些限制。所有写回主任务的操作（补充提示、子漏洞、新证据等）都会先生成提案，<b>只有你再次确认后才会写回主任务</b>；行动结果先进入旁路草稿，写回需要再次确认。
          </div>
          <div style={{ fontSize: 11.5, color: "var(--muted)" }}>是否允许旁路探测？</div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <button type="button" className="primary" onClick={() => void confirmAction()} disabled={modeBusy} style={{ ...SMALL_BTN, height: 32 }}>
              {modeBusy ? "开启中…" : "允许旁路探测"}
            </button>
            <button type="button" className="ghost" onClick={cancelActionConfirm} disabled={modeBusy} style={{ ...SMALL_BTN, height: 32 }}>
              取消
            </button>
          </div>
          {modeError ? (
            <div role="alert" style={{ color: "var(--bad)", fontSize: 11.5, lineHeight: 1.55, overflowWrap: "anywhere" }}>
              {modeError}
            </div>
          ) : null}
        </div>
      ) : (
        <>
          {modeError ? (
            <div role="alert" style={{ color: "var(--bad)", fontSize: 11.5, lineHeight: 1.55, overflowWrap: "anywhere" }}>
              {modeError}
            </div>
          ) : null}
          {mode === "action" ? (
            <div role="status" style={{ ...HINT_BANNER, border: "1px solid var(--warn)", background: "var(--warn-soft)" }}>
              <span style={{ display: "inline-flex", color: "var(--warn)" }}>
                <Icon name="bolt" size={13} />
              </span>
              <span style={{ flex: 1, minWidth: 160 }}>
                行动模式已开启：沿用任务 scope / 限流 / 安全围栏；行动结果先进入旁路草稿，写回主任务需在提案中再次确认。
              </span>
            </div>
          ) : (
            <div role="status" style={{ ...HINT_BANNER, border: "1px solid var(--line)", background: "var(--surface-2)" }}>
              <span style={{ display: "inline-flex", color: "var(--muted)" }}>
                <Icon name="lock" size={13} />
              </span>
              <span style={{ flex: 1, minWidth: 160 }}>
                只读模式：只读取证据与任务信息，不会写入主任务；待确认提案在此模式下不显示写回按钮。需要旁路探测时请点击「行动」并二次确认。
              </span>
            </div>
          )}
        </>
      )}

      {/* 引用详情（内联，不叠加抽屉） */}
      {citation ? (
        <div
          style={{
            border: "1px solid var(--line)",
            borderRadius: 10,
            background: "var(--surface-2)",
            padding: "8px 10px",
            maxHeight: 240,
            overflowY: "auto",
            minWidth: 0,
          }}
        >
          <CitationDetailCard citation={citation} compact onClose={() => setCitation(null)} />
        </div>
      ) : null}

      <ChatThread
        messages={run.messages}
        busy={run.busy}
        stopping={run.stopping}
        phase={run.phase}
        streamError={run.streamError}
        conversationKey={`${fidKey}:${sid || "new"}`}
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
                  toast.push("err", "读取旁路会话消息失败");
                });
              }
            : undefined
        }
        emptyState={
          initialLoading ? (
            <div className="muted" style={{ textAlign: "center", padding: "36px 12px", fontSize: 12.5 }}>
              正在读取该漏洞的旁路会话…
            </div>
          ) : (
            <Empty
              icon="chat"
              title="就这条漏洞继续追问"
              hint="只读模式下可以问证据、影响与下一步验证思路；需要旁路探测或写回时，请开启行动模式（需二次确认）。"
              action={
                <div className="row wrap" style={{ gap: 8, justifyContent: "center" }}>
                  {SUGGESTIONS.map((q) => (
                    <button
                      key={q}
                      type="button"
                      className="ghost"
                      disabled={run.busy || initialLoading}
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
          )
        }
        style={{ flex: 1, minHeight: 0 }}
        ariaLabel="旁路对话消息"
      />

      <ProposalList
        proposals={run.proposals}
        readOnly={actionLocked}
        onConfirm={actionLocked ? undefined : handleConfirm}
        onReject={actionLocked ? undefined : handleReject}
        maxPendingHeight={210}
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
        disabled={initialLoading}
        notice={notice}
        placeholder="就这条漏洞追问，或让助手给出下一步验证 / 利用建议…（Enter 发送，Shift+Enter 换行）"
        hint={composerHint}
        minHeight={40}
        maxHeight={150}
        ariaLabel="旁路追问输入框"
      />
    </div>
  );
}

function truncateText(s: string, max: number): string {
  return s.length > max ? s.slice(0, Math.max(0, max - 1)) + "…" : s;
}
