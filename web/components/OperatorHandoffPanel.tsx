"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import type { Handoff, HandoffPhase, TakeoverScreenshot, TakeoverStatus } from "@/lib/api";
import { Card, Icon, relTime, useToast } from "@/components/ui";

/**
 * Operator handoff queue（人工接管：图形验证码 / 短信 / 2FA / 浏览器）。
 *
 * 只消费既有 API：GET /api/handoffs/pending、GET /api/handoffs?status=approved、
 * POST /api/tasks/{id}/handoffs、POST /api/handoffs/{id}/approve|deny|handback。
 * 批准后额外轮询 GET /api/tasks/{id}/takeover 与
 * GET /api/tasks/{id}/browser/screenshot?format=base64，展示实时状态与画面；
 * 没有浏览器上下文 / 没装 Playwright 时只显示提示（接口仍返回 200）。
 * 不存储验证码、密码、Cookie —— 备注/说明只写状态文字。
 */

const PHASES: { value: HandoffPhase; label: string }[] = [
  { value: "captcha", label: "图形验证码" },
  { value: "sms", label: "短信验证码" },
  { value: "2fa", label: "两步验证 2FA" },
  { value: "browser", label: "浏览器接管" },
];

const PHASE_LABEL: Record<string, string> = {
  captcha: "图形验证码",
  sms: "短信验证码",
  "2fa": "两步验证 2FA",
  browser: "浏览器接管",
  egress: "出网扩权审批",
};

/** 出网审批不是浏览器接管：文案/后续动作都按“授权”处理。 */
const isEgress = (h: Handoff) => h.phase === "egress";

const statusLabel = (h: Handoff): string => {
  if (isEgress(h)) {
    if (h.status === "pending") return "待审批 · 出网已拦截";
    if (h.status === "approved") return "已批准 · 出网放行";
    if (h.status === "denied") return "已拒绝 · 出网拦截";
    if (h.status === "handed_back") return "已撤销 · 出网拦截";
  }
  return STATUS_LABEL[h.status] || h.status;
};

const targetLabel = (h: Handoff): string => {
  const t = h.target;
  if (!t || !t.host) return "";
  const scheme = t.scheme ? `${t.scheme}://` : "";
  const port = t.port !== null && t.port !== undefined ? `:${t.port}` : "";
  return `${scheme}${t.host}${port}`;
};

const STATUS_LABEL: Record<string, string> = {
  pending: "待处理",
  approved: "已批准 · 接管中",
  denied: "已拒绝",
  handed_back: "已交还",
};

type Action = "approve" | "deny" | "handback";

const LIVE_INTERVAL_MS = 2500;

export interface HandoffTaskOption {
  id: string;
  title?: string;
  goal?: string;
}

/**
 * 已批准接管后的操作员实时视图：轮询 takeover 状态 + 浏览器截图。
 * 仅在 handoff.status === "approved" 时挂载；交还/拒绝后队列刷新即卸载。
 * 没有浏览器上下文（或未装 Playwright）时只显示说明，不把它当成错误。
 */
function TakeoverLive({ taskId, handoffId }: { taskId: string; handoffId: string }) {
  const [state, setState] = useState<TakeoverStatus | null>(null);
  const [shot, setShot] = useState("");
  const [shotUrl, setShotUrl] = useState("");
  const [updatedAt, setUpdatedAt] = useState(0);
  const [err, setErr] = useState("");
  const [notice, setNotice] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [auto, setAuto] = useState(true);
  const inflight = useRef(false);

  const refresh = useCallback(async () => {
    if (inflight.current) return;
    inflight.current = true;
    setRefreshing(true);
    try {
      const st = await api.takeoverStatus(taskId);
      setState(st);
      let note = "";
      const stillMine = !st.handoff_id || st.handoff_id === handoffId;
      if (!stillMine) {
        setShot("");
        note = "接管记录已变化，等待队列刷新…";
      } else if (!st.browser) {
        setShot("");
        note = st.bridge_error
          ? `浏览器桥接异常：${st.bridge_error}`
          : st.playwright === false
            ? "未检测到可用的 Playwright / 浏览器上下文，暂无实时画面。"
            : "该任务没有运行中的浏览器上下文，暂无实时画面。";
      } else if (!st.operator_active) {
        setShot("");
        note = "接管已结束或尚未批准，实时画面已暂停。";
      } else if (st.screenshot_available === false) {
        setShot("");
        note = "当前状态不允许操作员截图，等待人工接管生效…";
      } else {
        // 只有 approved（服务端推导 as_operator=true）才拉取并展示操作员画面。
        const img: TakeoverScreenshot = await api.takeoverScreenshot(taskId);
        if (img.as_operator) {
          const src =
            img.data_url || (img.base64 ? `data:${img.mime || "image/png"};base64,${img.base64}` : "");
          if (src) {
            setShot(src);
            setShotUrl(img.url || st.url || "");
            setUpdatedAt(Date.now());
          } else {
            setShot("");
            note = "截图返回为空。";
          }
        } else {
          setShot("");
          note = "只有已批准的操作员接管才能查看实时画面。";
        }
      }
      setNotice(note);
      setErr("");
    } catch (e) {
      setErr(String(e));
    } finally {
      inflight.current = false;
      setRefreshing(false);
    }
  }, [taskId, handoffId]);

  useEffect(() => {
    refresh();
    if (!auto) return;
    // 轻量轮询；页面在后台时暂停，切回前台会立即刷新。
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") refresh();
    }, LIVE_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [auto, refresh]);

  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState === "visible") refresh();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => document.removeEventListener("visibilitychange", onVisible);
  }, [refresh]);

  const save = () => {
    if (!shot) return;
    const a = document.createElement("a");
    a.href = shot;
    a.download = `task-${taskId}-takeover.png`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  const url = shotUrl || state?.url || "";

  return (
    <div>
      <div className="row wrap" style={{ justifyContent: "space-between", gap: 8, marginBottom: 8 }}>
        <div className="row wrap" style={{ gap: 6, fontSize: 12 }}>
          <span className="chip ok">
            <Icon name="target" size={12} /> 操作员实时画面
          </span>
          {state ? (
            <span className={`chip ${state.browser ? "ok" : "chip-muted"}`}>
              <Icon name="activity" size={12} />{" "}
              {state.browser
                ? state.operator_active
                  ? "浏览器在线 · 接管中"
                  : "浏览器在线"
                : "无浏览器上下文"}
            </span>
          ) : null}
          {url ? (
            <span
              className="mono muted"
              title={url}
              style={{
                fontSize: 11.5,
                maxWidth: 420,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {url}
            </span>
          ) : null}
          {state ? (
            <span className="muted" style={{ fontSize: 11.5 }}>· 已捕获 {state.captures} 条流量</span>
          ) : null}
          {updatedAt ? (
            <span className="muted" style={{ fontSize: 11.5 }}>
              · 画面更新于 {relTime(new Date(updatedAt).toISOString())}
            </span>
          ) : null}
        </div>
        <div className="row" style={{ gap: 6 }}>
          <button
            type="button"
            className="ghost"
            onClick={() => setAuto((v) => !v)}
            title={auto ? "暂停自动刷新画面" : "恢复自动刷新画面"}
          >
            <Icon name={auto ? "pause" : "play"} size={13} /> {auto ? "暂停刷新" : "自动刷新"}
          </button>
          <button
            type="button"
            className="ghost"
            onClick={() => refresh()}
            disabled={refreshing}
            title="立即刷新状态与画面"
          >
            <Icon name="refresh" size={13} /> 刷新
          </button>
          {shot ? (
            <button type="button" className="ghost" onClick={save} title="保存当前画面（PNG）">
              <Icon name="download" size={13} /> 保存
            </button>
          ) : null}
        </div>
      </div>

      {err ? (
        <div className="banner" style={{ marginBottom: 8, fontSize: 12 }}>
          <Icon name="x" size={14} /> 实时画面刷新失败：{err}
        </div>
      ) : null}
      {notice ? (
        <div
          className="row"
          style={{ gap: 6, fontSize: 12, color: "var(--muted)", marginBottom: shot ? 8 : 0 }}
        >
          <Icon name="clock" size={13} /> <span>{notice}</span>
        </div>
      ) : null}
      {shot ? (
        <img
          alt={`任务 ${taskId} 浏览器实时画面`}
          src={shot}
          style={{
            display: "block",
            width: "100%",
            maxHeight: 460,
            objectFit: "contain",
            objectPosition: "top center",
            border: "1px solid var(--line)",
            borderRadius: 8,
            background: "#0b1020",
          }}
        />
      ) : refreshing && !state ? (
        <div className="skeleton" style={{ height: 160 }} />
      ) : null}
      <div className="muted" style={{ fontSize: 11.5, marginTop: 6 }}>
        画面只读、自动刷新；验证完成后点“交还任务”，agent 会继续使用同一个浏览器上下文（截图不写入报告/备注）。
      </div>
    </div>
  );
}

export default function OperatorHandoffPanel({
  tasks = [],
  onOpen,
}: {
  tasks?: HandoffTaskOption[];
  onOpen?: (id: string) => void;
}) {
  const [items, setItems] = useState<Handoff[]>([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<{ id: string; action: Action } | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [collapsed, setCollapsed] = useState(true);
  const [taskId, setTaskId] = useState("");
  const [phase, setPhase] = useState<HandoffPhase>("captcha");
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const { push } = useToast();

  const load = useCallback(async () => {
    try {
      // 待处理的可以批准/拒绝；已批准的还要能交还，所以一起拉（握手队列不含终态）。
      const [pending, approved] = await Promise.all([
        api.pendingHandoffs(),
        api.handoffs({ status: "approved", limit: 50 }),
      ]);
      const seen = new Set<string>();
      setItems(
        [...pending.items, ...approved.items].filter((h) => {
          if (seen.has(h.id)) return false;
          seen.add(h.id);
          return true;
        }),
      );
      setErr("");
    } catch (e) {
      setErr(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    // 轻量轮询；页面在后台时不刷（审批/交还后还会主动 load）。
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") load();
    }, 8000);
    return () => window.clearInterval(timer);
  }, [load]);

  const act = async (h: Handoff, action: Action) => {
    if (busy) return;
    const note = (notes[h.id] || "").trim();
    setBusy({ id: h.id, action });
    try {
      const body = { actor: "web-operator", note };
      const egress = isEgress(h);
      if (action === "approve") await api.approveHandoff(h.id, body);
      else if (action === "deny") await api.denyHandoff(h.id, body);
      else await api.handbackHandoff(h.id, body);
      push(
        "ok",
        action === "approve"
          ? egress
            ? "已批准该出网请求：agent 重试同一 host:port 时放行"
            : "已批准接管：请操作员完成验证后交还"
          : action === "deny"
            ? egress
              ? "已拒绝该出网请求，目标继续被拦截"
              : "已拒绝本次接管请求"
            : egress
              ? "已撤销出网授权，该目标重新被拦截"
              : "已交还任务，worker 可以继续",
      );
      setNotes((n) => {
        const next = { ...n };
        delete next[h.id];
        return next;
      });
      await load();
    } catch (e) {
      setErr(String(e));
      push("err", String(e));
    } finally {
      setBusy(null);
    }
  };

  const submit = async () => {
    const tid = taskId.trim();
    if (!tid) {
      push("err", "请选择或输入关联任务 ID");
      return;
    }
    if (submitting) return;
    setSubmitting(true);
    try {
      await api.requestHandoff(tid, { phase, reason: reason.trim() });
      push("ok", "已发起接管请求，等待操作员批准");
      setShowForm(false);
      setReason("");
      await load();
    } catch (e) {
      setErr(String(e));
      push("err", String(e));
    } finally {
      setSubmitting(false);
    }
  };

  const pendingCount = items.filter((h) => h.status === "pending").length;
  const approvedCount = items.filter((h) => h.status === "approved").length;

  return (
    <Card
      title={
        <span className="row" style={{ gap: 7 }}>
          <Icon name="user" size={15} /> 操作员接管
          {pendingCount > 0 ? (
            <span className="chip bad">
              <Icon name="clock" size={12} /> {pendingCount} 待处理
            </span>
          ) : (
            <span className="chip chip-muted">无待处理</span>
          )}
          {approvedCount > 0 ? <span className="chip ok">{approvedCount} 生效中</span> : null}
        </span>
      }
      extra={
        <div className="row" style={{ gap: 6 }}>
          <button
            type="button"
            className="ghost"
            aria-expanded={!collapsed}
            onClick={() => setCollapsed((v) => !v)}
            title={collapsed ? "展开操作员接管队列" : "收起操作员接管队列"}
          >
            <Icon name={collapsed ? "plus" : "x"} size={14} /> {collapsed ? "展开" : "收起"}
          </button>
          <button
            type="button"
            className="ghost"
            aria-expanded={showForm}
            onClick={() => setShowForm((v) => !v)}
            title="手工登记一条验证码 / 短信 / 2FA / 浏览器接管请求"
          >
            <Icon name={showForm ? "x" : "plus"} size={14} /> {showForm ? "收起表单" : "发起接管请求"}
          </button>
          <button type="button" className="ghost icon" title="刷新接管队列" onClick={() => load()}>
            <Icon name="refresh" size={14} />
          </button>
        </div>
      }
    >
      {collapsed ? (
        <div className="muted" style={{ fontSize: 12 }}>
          {pendingCount > 0 || approvedCount > 0
            ? `${pendingCount} 条待处理，${approvedCount} 条生效中；点击“展开”处理。`
            : "暂无待接管的请求。点击“展开”查看接管队列或发起接管请求。"}
        </div>
      ) : (
        <>
      {err && (
        <div className="banner" style={{ marginBottom: 10 }}>
          <Icon name="x" size={15} /> {err}
        </div>
      )}

      {showForm && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
          style={{
            border: "1px solid var(--line)",
            borderRadius: 10,
            padding: 12,
            marginBottom: 12,
            background: "var(--surface-2)",
          }}
        >
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 10 }}>
            <label>
              <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>关联任务 ID</div>
              <input
                list="operator-handoff-task-ids"
                value={taskId}
                onChange={(e) => setTaskId(e.target.value)}
                placeholder="选择或输入任务 ID（t_…）"
                autoComplete="off"
              />
              <datalist id="operator-handoff-task-ids">
                {tasks.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.title || t.goal || t.id}
                  </option>
                ))}
              </datalist>
            </label>
            <label>
              <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>接管阶段</div>
              <select value={phase} onChange={(e) => setPhase(e.target.value as HandoffPhase)}>
                {PHASES.map((p) => (
                  <option key={p.value} value={p.value}>
                    {p.label}（{p.value}）
                  </option>
                ))}
              </select>
            </label>
            <label>
              <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>说明（可选）</div>
              <input
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                maxLength={300}
                placeholder="例如：登录页出现图形验证码，需要人工完成"
              />
            </label>
          </div>
          <div
            className="row wrap"
            style={{ justifyContent: "space-between", gap: 10, marginTop: 10 }}
          >
            <span className="muted" style={{ fontSize: 11.5 }}>
              说明与备注只写状态；短信 / 2FA 验证码、密码、Cookie 不要填在这里。
            </span>
            <div className="row" style={{ gap: 8 }}>
              <button type="button" className="btn ghost" disabled={submitting} onClick={() => setShowForm(false)}>
                取消
              </button>
              <button type="submit" className="primary" disabled={submitting || !taskId.trim()}>
                <Icon name={submitting ? "clock" : "plus"} size={14} /> {submitting ? "提交中…" : "提交请求"}
              </button>
            </div>
          </div>
        </form>
      )}

      {loading ? (
        <div className="skeleton" style={{ height: 40 }} />
      ) : items.length === 0 ? (
        <div className="row wrap" style={{ gap: 8, color: "var(--muted)", fontSize: 13 }}>
          <Icon name="check" size={14} />
          <span>
            暂无待接管的请求。agent 遇到验证码、短信、2FA、需要人工操作浏览器，或请求访问任务范围外的出网目标时会在这里发起申请。
          </span>
        </div>
      ) : (
        <div className="stack" style={{ gap: 8 }}>
          {items.map((h) => {
            const isBusy = busy?.id === h.id;
            const pending = h.status === "pending";
            const approved = h.status === "approved";
            return (
              <div
                key={h.id}
                style={{
                  border: "1px solid var(--line)",
                  borderRadius: 10,
                  padding: "10px 12px",
                  background: "var(--surface-2)",
                }}
              >
                <div className="row wrap" style={{ justifyContent: "space-between", gap: 8 }}>
                  <div className="row wrap" style={{ gap: 6 }}>
                    <span className={`chip ${pending ? "bad" : approved ? "ok" : "chip-muted"}`}>
                      <Icon name={pending ? "clock" : isEgress(h) ? "target" : "user"} size={12} /> {statusLabel(h)}
                    </span>
                    <span className="chip">{PHASE_LABEL[h.phase] || h.phase}</span>
                    <span className="mono muted" style={{ fontSize: 12 }}>{h.id}</span>
                  </div>
                  <span className="muted" style={{ fontSize: 11.5 }}>{relTime(h.created_at)}</span>
                </div>

                <div className="row wrap" style={{ gap: 6, marginTop: 8, fontSize: 12 }}>
                  <span className="muted">任务</span>
                  {onOpen ? (
                    <button
                      type="button"
                      className="link mono"
                      title="打开任务详情"
                      onClick={() => onOpen(h.task_id)}
                    >
                      {h.task_id}
                    </button>
                  ) : (
                    <span className="mono">{h.task_id}</span>
                  )}
                  <span className="muted">· 发起人 {h.requested_by || "agent"}</span>
                  {h.intent_id !== null && h.intent_id !== undefined && (
                    <span className="muted">· intent #{h.intent_id}</span>
                  )}
                  {targetLabel(h) ? (
                    <span className="chip mono" title="该审批只覆盖这个 host:port">
                      出网目标 {targetLabel(h)}
                    </span>
                  ) : null}
                  {h.reason ? <span>· {h.reason}</span> : null}
                </div>

                {approved && (h.approved_by || h.approved_at) ? (
                  <div className="muted" style={{ fontSize: 12, marginTop: 5 }}>
                    已由 {h.approved_by || "operator"} 批准
                    {h.approved_at ? ` · ${relTime(h.approved_at)}` : ""}
                    {h.approval_note ? ` · ${h.approval_note}` : ""}
                  </div>
                ) : null}

                <div className="row wrap" style={{ gap: 8, marginTop: 10 }}>
                  <input
                    value={notes[h.id] || ""}
                    onChange={(e) => setNotes((n) => ({ ...n, [h.id]: e.target.value }))}
                    placeholder="备注（可选，只写状态，勿填验证码 / 密码 / Cookie）"
                    aria-label={`${h.id} 处理备注`}
                    maxLength={200}
                    disabled={isBusy}
                    style={{ flex: "1 1 220px", minWidth: 170, padding: "6px 9px", fontSize: 12 }}
                  />
                  {pending ? (
                    <>
                      <button
                        type="button"
                        className="primary"
                        disabled={!!busy}
                        onClick={() => act(h, "approve")}
                        title={isEgress(h) ? "批准后 agent 才能访问该 host:port（仅本任务）" : "批准后由操作员接管该步骤"}
                      >
                        <Icon name={isBusy && busy?.action === "approve" ? "clock" : "check"} size={14} />{" "}
                        {isBusy && busy?.action === "approve"
                          ? "处理中…"
                          : isEgress(h)
                            ? "批准出网"
                            : "批准接管"}
                      </button>
                      <button
                        type="button"
                        className="danger"
                        disabled={!!busy}
                        onClick={() => act(h, "deny")}
                        title={isEgress(h) ? "拒绝该出网请求，agent 需换范围内目标" : "拒绝本次接管，agent 需换其它路径"}
                      >
                        <Icon name={isBusy && busy?.action === "deny" ? "clock" : "x"} size={14} />{" "}
                        {isBusy && busy?.action === "deny" ? "处理中…" : "拒绝"}
                      </button>
                    </>
                  ) : approved ? (
                    <button
                      type="button"
                      className="primary"
                      disabled={!!busy}
                      onClick={() => act(h, "handback")}
                      title={isEgress(h) ? "撤销出网授权，该目标重新被拦截" : "操作员完成后交还，worker 继续执行"}
                    >
                      <Icon name={isBusy ? "clock" : "arrow"} size={14} />{" "}
                      {isBusy ? "处理中…" : isEgress(h) ? "撤销授权" : "交还任务"}
                    </button>
                  ) : null}
                </div>

                {approved && !isEgress(h) ? (
                  <div style={{ marginTop: 10, paddingTop: 10, borderTop: "1px solid var(--line)" }}>
                    <TakeoverLive key={h.id} taskId={h.task_id} handoffId={h.id} />
                  </div>
                ) : null}
                {approved && isEgress(h) ? (
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 6 }}>
                    出网审批仅对本任务的该 host:port 生效，直到撤销；不是浏览器接管，没有接管画面。
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      )}
        </>
      )}
    </Card>
  );
}
