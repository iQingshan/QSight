"use client";

import { Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api } from "@/lib/api";
import type { ChatMessage, ChatSession } from "@/lib/api";
import { Card, Empty, Icon, relTime, useToast } from "@/components/ui";

const QUICK = [
  "帮我测一下 http://127.0.0.1:8099 这个站点的入口",
  "现在有哪些任务？进度怎么样",
  "把刚才任务的复盘经验记下来",
];

function ChatPage({ taskId = "" }: { taskId?: string }) {
  const [sessions, setSessions] = useState<ChatSession[]>([]);
  const [sid, setSid] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const feedRef = useRef<HTMLDivElement | null>(null);
  const { push } = useToast();

  const loadSessions = () => api.chatSessions().then((r) => setSessions(r.items)).catch(() => {});
  useEffect(() => { loadSessions(); }, []);
  useEffect(() => {
    if (!sid) { setMessages([]); return; }
    api.chatMessages(sid).then((r) => setMessages(r.items)).catch(() => {});
  }, [sid]);
  useEffect(() => { if (feedRef.current) feedRef.current.scrollTop = feedRef.current.scrollHeight; }, [messages.length]);

  const send = async (text?: string) => {
    const msg = (text ?? input).trim();
    if (!msg || busy) return;
    setBusy(true);
    setMessages((prev) => [...prev, { id: Date.now(), session_id: sid, role: "user", content: msg, tool_calls: [], created_at: new Date().toISOString() }]);
    setInput("");
    try {
      const r = await api.chat(msg, sid, taskId);
      setSid(r.session_id);
      setMessages((prev) => [...prev, { id: Date.now() + 1, session_id: r.session_id, role: "assistant", content: r.reply, tool_calls: r.tool_calls, created_at: new Date().toISOString() }]);
      loadSessions();
    } catch (e) {
      push("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>对话</h1>
          <div className="sub">直接说需求就能建任务、查进度、暂停恢复；长任务在后台继续跑，你可以随时追问。{taskId ? `（当前聚焦任务 ${taskId}）` : ""}</div>
        </div>
        <div className="spacer" />
        <button className="primary" onClick={() => { setSid(""); setMessages([]); }}>
          <Icon name="plus" size={15} /> 新对话
        </button>
      </div>

      <div className="chat-wrap">
        <Card title="会话" className="scroll-y">
          {sessions.length === 0 ? <div className="muted" style={{ fontSize: 12 }}>还没有会话</div> : (
            <div className="chat-sessions">
              {sessions.map((s) => (
                <div key={s.id} className={`chat-session ${s.id === sid ? "active" : ""}`} onClick={() => setSid(s.id)}>
                  <div style={{ fontWeight: 550 }}>{s.title || "新对话"}</div>
                  <div className="muted" style={{ fontSize: 11 }}>{relTime(s.updated_at)} · {s.messages ?? 0} 条</div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card className="chat-panel">
          <div className="chat-feed" ref={feedRef}>
            {messages.length === 0 ? (
              <Empty icon="chat" title="需要我做什么？"
                hint="例如：帮我测一下某个站点；或者问现在有什么任务在跑。给「目标 + 授权范围」我就会建任务。"
                action={<div className="row wrap" style={{ gap: 8, justifyContent: "center" }}>
                  {QUICK.map((q) => <button key={q} className="ghost" onClick={() => send(q)}>{q}</button>)}
                </div>} />
            ) : messages.map((m) => (
              <div key={m.id} className={`bubble ${m.role}`}>
                {m.content}
                {(m.tool_calls?.length ?? 0) > 0 && (
                  <div className="tools">
                    {m.tool_calls.map((c, i) => <span key={i} className="chip">⚙ {c.tool}</span>)}
                  </div>
                )}
              </div>
            ))}
            {busy && <div className="bubble assistant">处理中…</div>}
          </div>
          <div className="composer">
            <textarea value={input} placeholder="说需求，或贴一个 URL…（Enter 发送，Shift+Enter 换行）"
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }} />
            <button className="primary" disabled={busy || !input.trim()} onClick={() => send()}>
              <Icon name="arrow" size={15} /> 发送
            </button>
          </div>
        </Card>
      </div>
    </div>
  );
}


function Inner() {
  const params = useSearchParams();
  return <ChatPage taskId={params.get("task") || ""} />;
}

export default function ChatPageWrapper() {
  return (
    <Suspense fallback={<div className="skeleton" style={{ height: 200 }} />}>
      <Inner />
    </Suspense>
  );
}
