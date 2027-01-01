"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "@/lib/api";
import type {
  Activity,
  QuestionActionClaim,
  QuestionActionWaiter,
  QuestionAttemptClaim,
  QuestionAttemptIntent,
  QuestionAttemptState,
  QuestionObjectLock,
  TaskQuestion,
  TaskQuestionsResponse,
} from "@/lib/types";
import {
  Card,
  Copyable,
  Empty,
  Icon,
  INTENT_STATE_LABEL,
  absTime,
  relTime,
} from "@/components/ui";

/**
 * 调度看板（control-plane）面板：问题、尝试租约、动作锁与等待者。
 *
 * - 数据来自 GET /api/tasks/{id}/questions，完全独立于任务摘要/图加载；
 *   打开本标签页才请求，不会拖慢其他面板。
 * - 页面可见时每 8s 兜底轮询；SSE 活动（问题解决/重开、尝试被取代、claim/暂停/恢复
 *   等标题）只做约 2s 一次的节流刷新；任务数据（updated_at）变化也会触发一次。
 * - 已结束任务（done/failed/stopped）显示只读历史并停止兜底轮询，仍可手动刷新。
 */
const POLL_MS = 8000;
// 任意两次请求之间的最小间隔：事件风暴最多每 2s 多打一次。
const MIN_FETCH_GAP_MS = 2000;
// 待解决 / 已解决分组各自的每页条数；分页只是对已加载数据的客户端切片，不额外请求。
const PAGE_SIZE = 5;
// 只有标题/类型命中这些词的活动才触发刷新；其余事件等兜底轮询。
const ACTIVITY_HINT_RE = /问题|尝试|取代|恢复|暂停|claim|question|lock|waiter|租约/i;
const TERMINAL_TASK_STATUS = new Set([
  "done", "failed", "stopped", "cancelled", "canceled", "timed_out", "interrupted",
]);

type QuestionFilter = "all" | "open" | "resolved";

type AttemptRow = {
  key: string;
  intentId: number;
  summary: string;
  intentState: string;
  intentWorker: string;
  owner: string;
  slot: number | null;
  state: QuestionAttemptState | string;
  leaseAlive: boolean;
  leaseRemainingS: number;
  leaseUntil: number;
  tokenPrefix: string;
  cancelRequested: boolean;
  superseded: boolean;
  cancelReason: string;
  supersededBy: string;
  hasClaim: boolean;
};

type QuestionView = {
  question: TaskQuestion;
  resolved: boolean;
  attempts: AttemptRow[];
  claimCount: number;
  queuedCount: number;
  actionClaims: QuestionActionClaim[];
  locks: QuestionObjectLock[];
  waiters: QuestionActionWaiter[];
};

const ATTEMPT_STATE_LABEL: Record<string, string> = {
  active: "租约中",
  resolving: "已解决 · 收尾中",
  lease_expired: "租约过期",
  superseded: "已取消 / 被取代",
  queued: "排队中",
  finished: "已完成",
  failed: "失败",
  cancelled: "已取消",
  no_lease: "执行中 · 无租约",
  inactive: "非活跃",
};

const ATTEMPT_STATE_TONE: Record<string, string> = {
  active: "active",
  resolving: "resolving",
  lease_expired: "expired",
  no_lease: "expired",
  superseded: "superseded",
  queued: "queued",
  finished: "finished",
  failed: "failed",
  cancelled: "cancelled",
  inactive: "neutral",
};

function fmtRemaining(seconds: number): string {
  const s = Math.max(0, Math.round(Number(seconds) || 0));
  if (s >= 3600) {
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return m ? `${h} 小时 ${m} 分` : `${h} 小时`;
  }
  if (s >= 60) {
    const m = Math.floor(s / 60);
    const r = s % 60;
    return r ? `${m} 分 ${r} 秒` : `${m} 分`;
  }
  return `${s} 秒`;
}

/** 从 question_key 解析 target / aspect / 维度。key 形如 `explore:<target>|<family>|<dim>`。 */
function parseIdentity(q: TaskQuestion): { target: string; aspect: string; dim: string } {
  const key = String(q.question_key || "");
  const finding = /^verify:finding:(\d+)$/.exec(key);
  if (finding) return { target: `finding #${finding[1]}`, aspect: "finding 验证", dim: "" };
  const matched = /^(explore|verify):(.*)$/.exec(key);
  if (!matched) return { target: "—", aspect: q.lane || "general", dim: key };
  const parts = matched[2].split("|");
  return {
    target: parts[0] || "全局",
    aspect: parts[1] || q.lane || "general",
    dim: parts.slice(2).join("|"),
  };
}

function questionState(q: TaskQuestion): { cls: string; label: string } {
  const s = String(q.status || "").toLowerCase();
  if (s === "resolved") return { cls: "resolved", label: "已解决" };
  if (s === "open") return { cls: "open", label: "待解决" };
  return { cls: "other", label: q.status || "未知状态" };
}

function policyMeta(policy: string): { label: string; title: string; verified: boolean } {
  const p = String(policy || "").toLowerCase();
  if (p === "verified") {
    return {
      label: "策略 verified · 需独立验证",
      title: "verified：必须由独立验证/证据链确认；同一动作的观察结果不会自动扩散并解决本问题。",
      verified: true,
    };
  }
  if (p === "observed") {
    return {
      label: "策略 observed · 观察到即解决",
      title: "observed：任一尝试记录到对应观察/事实即可解决，结果可扩散给等待同一动作的其他问题。",
      verified: false,
    };
  }
  return { label: `策略 ${policy || "—"}`, title: "解决策略（resolution_policy）", verified: false };
}

function claimToRow(c: QuestionAttemptClaim): AttemptRow {
  return {
    key: `claim-${c.intent_id}`,
    intentId: c.intent_id,
    summary: c.intent_summary || "（无摘要）",
    intentState: c.intent_state || "",
    intentWorker: c.intent_worker || "",
    owner: c.worker || c.intent_worker || "",
    slot: c.slot,
    state: c.attempt_state,
    leaseAlive: c.lease_alive,
    leaseRemainingS: c.lease_remaining_s,
    leaseUntil: c.lease_until,
    tokenPrefix: c.claim_token_prefix || "",
    cancelRequested: c.cancel_requested,
    superseded: c.superseded,
    cancelReason: c.cancel_reason || "",
    supersededBy: c.superseded_by || "",
    hasClaim: true,
  };
}

function intentToRow(it: QuestionAttemptIntent): AttemptRow {
  return {
    key: `intent-${it.intent_id}`,
    intentId: it.intent_id,
    summary: it.intent_summary || "（无摘要）",
    intentState: it.intent_state || "",
    intentWorker: it.intent_worker || "",
    owner: it.intent_worker || "",
    slot: null,
    state: it.attempt_state,
    leaseAlive: false,
    leaseRemainingS: 0,
    leaseUntil: 0,
    tokenPrefix: "",
    cancelRequested: it.cancel_requested,
    superseded: it.superseded,
    cancelReason: it.cancel_reason || "",
    supersededBy: it.superseded_by || "",
    hasClaim: false,
  };
}

function AttemptItem({ a }: { a: AttemptRow }) {
  const stateLabel = ATTEMPT_STATE_LABEL[a.state] || INTENT_STATE_LABEL[a.intentState] || a.state || "—";
  const tone = ATTEMPT_STATE_TONE[a.state] || "neutral";
  const showCancel = a.cancelRequested || a.superseded;
  return (
    <div className={`qb-attempt ${tone}`}>
      <div className="qb-attempt-head">
        <span className="qb-intent">意图 #{a.intentId}</span>
        <span className={`qb-badge ${tone}`}>{stateLabel}</span>
        {a.hasClaim ? (
          <span className="qb-slot">slot {a.slot ?? 0}</span>
        ) : (
          <span className="qb-slot">未持有租约</span>
        )}
        {a.owner ? <span className="chip chip-muted">owner {a.owner}</span> : null}
      </div>
      <div className="qb-attempt-sum" title={a.summary}>{a.summary}</div>
      <div className="qb-meta">
        <span>
          <Icon name="activity" size={12} /> 意图{" "}
          {INTENT_STATE_LABEL[a.intentState] || a.intentState || "—"}
        </span>
        {a.intentWorker ? <span>worker {a.intentWorker}</span> : null}
        {a.hasClaim ? (
          <span title={`租约到期：${absTime(a.leaseUntil)}`}>
            <Icon name="clock" size={12} />{" "}
            {a.leaseAlive ? `租约剩余 ${fmtRemaining(a.leaseRemainingS)}` : "租约已过期"}
          </span>
        ) : (
          <span><Icon name="clock" size={12} /> 无 claim 租约</span>
        )}
        {a.tokenPrefix ? (
          <span className="mono" title="claim token 仅显示前 6 位前缀，完整 token 不会离开服务端">
            token {a.tokenPrefix}…
          </span>
        ) : null}
      </div>
      {showCancel ? (
        <div className="qb-cancel">
          <Icon name="x" size={12} />
          <span>
            {a.superseded ? "已取消 / 被取代" : "已请求取消"}
            {a.cancelReason ? `：${a.cancelReason}` : ""}
            {a.supersededBy ? `（依据 ${a.supersededBy}）` : ""}
          </span>
        </div>
      ) : null}
    </div>
  );
}

function ActionClaimView({ c }: { c: QuestionActionClaim }) {
  const tone = c.superseded ? "superseded" : c.lease_alive ? "active" : "expired";
  const label = c.superseded ? "已取代" : c.lease_alive ? "持有租约" : "租约过期";
  return (
    <div className="qb-lease">
      <div className="qb-lease-head">
        <span className="qb-intent">意图 #{c.intent_id}</span>
        <span className={`qb-badge ${tone}`}>{label}</span>
        {c.worker ? <span className="chip chip-muted">owner {c.worker}</span> : null}
      </div>
      <span className="qb-key" title={c.action_key}>{c.action_key}</span>
      <div className="qb-meta">
        <span title={`租约到期：${absTime(c.lease_until)}`}>
          <Icon name="clock" size={12} />{" "}
          {c.lease_alive ? `租约剩余 ${fmtRemaining(c.lease_remaining_s)}` : "租约已过期"}
        </span>
        <span>到期 {absTime(c.lease_until)}</span>
        {c.intent_state ? (
          <span>意图 {INTENT_STATE_LABEL[c.intent_state] || c.intent_state}</span>
        ) : null}
        {c.claim_token_prefix ? (
          <span className="mono" title="claim token 仅显示前 6 位前缀">token {c.claim_token_prefix}…</span>
        ) : null}
      </div>
      {c.intent_summary ? (
        <div className="qb-lease-sum" title={c.intent_summary}>{c.intent_summary}</div>
      ) : null}
      {c.cancel_requested || c.superseded ? (
        <div className="qb-cancel">
          <Icon name="x" size={12} />
          <span>该动作的持有意图已被取代 / 取消。</span>
        </div>
      ) : null}
    </div>
  );
}

function ObjectLockView({ l }: { l: QuestionObjectLock }) {
  return (
    <div className="qb-lease">
      <div className="qb-lease-head">
        <span className="qb-key qb-obj" title={l.object_key}>{l.object_key}</span>
        <span className={`qb-badge ${l.lease_alive ? "active" : "expired"}`}>
          {l.lease_alive ? "写锁" : "租约过期"}
        </span>
      </div>
      <div className="qb-meta">
        <span>意图 #{l.intent_id}</span>
        {l.intent_worker ? <span>worker {l.intent_worker}</span> : null}
        <span title={`租约到期：${absTime(l.lease_until)}`}>
          <Icon name="clock" size={12} />{" "}
          {l.lease_alive ? `剩余 ${fmtRemaining(l.lease_remaining_s)}` : "租约已过期"}
        </span>
        {l.claim_token_prefix ? (
          <span className="mono" title="claim token 仅显示前 6 位前缀">token {l.claim_token_prefix}…</span>
        ) : null}
      </div>
      {l.intent_summary ? (
        <div className="qb-lease-sum" title={l.intent_summary}>{l.intent_summary}</div>
      ) : null}
    </div>
  );
}

function WaiterView({ w, currentKey }: { w: QuestionActionWaiter; currentKey: string }) {
  const otherQuestion = w.question_key && w.question_key !== currentKey;
  return (
    <div className="qb-wait" title={`等待 action：${w.action_key}`}>
      <span className="qb-badge queued">等待动作</span>
      <span className="qb-intent">意图 #{w.intent_id}</span>
      <span className="qb-wait-sum" title={w.intent_summary}>{w.intent_summary || w.question_key}</span>
      {otherQuestion ? (
        <span className="chip chip-muted qb-chip-ellipsis" title={w.question_key}>
          问题 {w.question_key}
        </span>
      ) : null}
      {w.intent_worker ? <span className="qb-slot">worker {w.intent_worker}</span> : null}
    </div>
  );
}

/**
 * 分组分页条：上一页 / 下一页 + “第 x / y 页 · 共 n 条”。
 * 纯客户端翻页：只改页码，不触发任何数据请求；首尾页按钮禁用。
 */
function Pager({ label, page, pageCount, total, onPage }: {
  label: string;
  page: number;
  pageCount: number;
  total: number;
  onPage: (next: number) => void;
}) {
  const atStart = page <= 1;
  const atEnd = page >= pageCount;
  return (
    <nav className="qb-pager" aria-label={`${label}分页`}>
      <span className="qb-pager-info" aria-live="polite">
        第 {page} / {pageCount} 页 · 共 {total} 条
      </span>
      <div className="qb-pager-controls">
        <button
          type="button"
          className="btn ghost qb-pager-btn"
          onClick={() => onPage(page - 1)}
          disabled={atStart}
          aria-label={`${label}：上一页`}
          title={atStart ? "已经是第一页" : `上一页（${label}）`}
        >
          <Icon name="chevronLeft" size={13} /> 上一页
        </button>
        <button
          type="button"
          className="btn ghost qb-pager-btn"
          onClick={() => onPage(page + 1)}
          disabled={atEnd}
          aria-label={`${label}：下一页`}
          title={atEnd ? "已经是最后一页" : `下一页（${label}）`}
        >
          下一页 <Icon name="chevronRight" size={13} />
        </button>
      </div>
    </nav>
  );
}

function QuestionCard({ view }: { view: QuestionView }) {
  const { question: q, resolved } = view;
  const ident = parseIdentity(q);
  const st = questionState(q);
  const policy = policyMeta(q.resolution_policy);
  return (
    <article className={`qb-q ${resolved ? "resolved" : "open"}`} aria-label={`问题 ${q.question_key}`}>
      <div className="qb-q-head">
        <div className="qb-q-main">
          <div className="qb-q-title">
            <span className={`qb-state ${st.cls}`}><i className="dot" /> {st.label}</span>
              <span className="qb-q-text" title={q.question_text || undefined}>{q.question_text || "（无问题描述）"}</span>
          </div>
          <div className="qb-q-key">
            <Copyable text={q.question_key}>
              <span className="qb-key">{q.question_key}</span>
            </Copyable>
          </div>
          <div className="row wrap qb-chips">
            <span className="chip" title={`目标：${ident.target}`}>
              <Icon name="target" size={12} /> {ident.target}
            </span>
            <span className="chip" title={`方面 / 技术族：${ident.aspect}`}>
              <Icon name="search" size={12} /> {ident.aspect}
            </span>
            {ident.dim && ident.dim !== "-" ? (
              <span className="chip chip-muted qb-chip-ellipsis" title={`维度 / 路径：${ident.dim}`}>
                {ident.dim}
              </span>
            ) : null}
            {q.lane ? (
              <span className="chip chip-muted" title="lane：primary / verify">lane {q.lane}</span>
            ) : null}
            <span className={`chip ${policy.verified ? "chip-warn" : "chip-muted"}`} title={policy.title}>
              {policy.label}
            </span>
            <span className="chip" title="同一问题允许的最大并行尝试数（slot 数）">
              <Icon name="activity" size={12} /> 并行上限 {q.max_parallel ?? 1}
            </span>
            {q.resolved_event_seq ? (
              <span className="chip chip-muted" title="解决事件序号">事件 #{q.resolved_event_seq}</span>
            ) : null}
          </div>
          {q.expected_assertions && q.expected_assertions.length > 0 ? (
            <div className="qb-expected">
              <span className="muted">预期断言</span>
              {q.expected_assertions.slice(0, 4).map((x, i) => (
                <span key={i} className="chip chip-muted qb-chip-ellipsis" title={x}>{x}</span>
              ))}
              {q.expected_assertions.length > 4 ? (
                <span className="muted">+{q.expected_assertions.length - 4}</span>
              ) : null}
            </div>
          ) : null}
        </div>
        <div className="qb-q-side">
          <span className="qb-mini" title="持有租约的尝试数">{view.claimCount} 租约</span>
          {view.queuedCount > 0 ? (
            <span className="qb-mini" title="排队中的尝试数">{view.queuedCount} 排队</span>
          ) : null}
        </div>
      </div>

      {resolved ? (
        <div className="qb-resolved-box">
          <Icon name="check" size={13} />
          <span>resolved_by_ref <b>{q.resolved_by_ref || "—"}</b></span>
          {q.resolved_by ? <span>· resolved_by <b>{q.resolved_by}</b></span> : null}
          {q.resolved_at ? (
            <span title={absTime(q.resolved_at)}>· {relTime(q.resolved_at)}解决</span>
          ) : null}
        </div>
      ) : null}

      <div className="qb-grid">
        <section className="qb-sec" aria-label="尝试">
          <div className="qb-sec-head">
            <span><Icon name="activity" size={13} /> 尝试记录</span>
            <span className="qb-count">{view.attempts.length}</span>
          </div>
          {view.attempts.length === 0 ? (
            <div className="qb-none">尚无关联意图。问题被领取后，尝试与租约会出现在这里。</div>
          ) : (
            <div>
              {view.attempts.map((a) => <AttemptItem key={a.key} a={a} />)}
            </div>
          )}
        </section>

        <section className="qb-sec" aria-label="租约与等待">
          <div className="qb-sec-head">
            <span><Icon name="lock" size={13} /> 动作级租约</span>
            <span className="qb-count">{view.actionClaims.length}</span>
          </div>
          {view.actionClaims.length === 0 ? (
            <div className="qb-none">无动作级租约（未占用共享动作）。</div>
          ) : (
            view.actionClaims.map((c) => (
              <ActionClaimView key={`${c.action_key}-${c.intent_id}`} c={c} />
            ))
          )}

          <div className="qb-subsec">
            <div className="qb-subsec-title">
              <Icon name="shield" size={12} /> 对象级写锁
              <span className="qb-count">{view.locks.length}</span>
            </div>
            {view.locks.length === 0 ? (
              <div className="qb-none">无对象级写锁。</div>
            ) : (
              view.locks.map((l) => <ObjectLockView key={`${l.object_key}-${l.intent_id}`} l={l} />)
            )}
          </div>

          <div className="qb-subsec">
            <div className="qb-subsec-title">
              <Icon name="clock" size={12} /> 动作等待者
              <span className="qb-count">{view.waiters.length}</span>
            </div>
            {view.waiters.length === 0 ? (
              <div className="qb-none">无等待中的尝试。</div>
            ) : (
              view.waiters.map((w) => (
                <WaiterView key={`${w.question_key}-${w.intent_id}`} w={w} currentKey={q.question_key} />
              ))
            )}
          </div>
        </section>
      </div>
    </article>
  );
}

export default function QuestionBoard({ taskId, taskUpdatedAt = "" }: {
  taskId: string;
  /** 任务记录的 updated_at：任务数据变化时触发一次节流刷新 */
  taskUpdatedAt?: string;
}) {
  const [data, setData] = useState<TaskQuestionsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [loadedAt, setLoadedAt] = useState(0);
  const [filter, setFilter] = useState<QuestionFilter>("all");
  // 两个分组各自独立的页码（1 起）；只在本地切片，不触发额外请求。
  const [openPage, setOpenPage] = useState(1);
  const [resolvedPage, setResolvedPage] = useState(1);

  const reqSeqRef = useRef(0);
  const inFlightRef = useRef(0);
  const lastFetchRef = useRef(0);
  const eventTimerRef = useRef<number | undefined>(undefined);
  const pendingRefreshRef = useRef(false);
  const taskIdRef = useRef(taskId);
  const taskStampRef = useRef(taskUpdatedAt);
  const terminalRef = useRef(false);
  taskIdRef.current = taskId;
  terminalRef.current = !!data && TERMINAL_TASK_STATUS.has(String(data.task_status || ""));

  /** 请求一次问题快照（同一时间只有一个在途请求；非 force 时受最小间隔限制）。 */
  const load = (opts: { manual?: boolean; force?: boolean } = {}) => {
    if (inFlightRef.current) return;
    const now = Date.now();
    if (!opts.force && now - lastFetchRef.current < MIN_FETCH_GAP_MS) return;
    const seq = ++reqSeqRef.current;
    inFlightRef.current = seq;
    lastFetchRef.current = now;
    if (opts.manual) setRefreshing(true);
    api.questions(taskIdRef.current)
      .then((res) => {
        if (seq !== reqSeqRef.current) return;
        setData(res);
        setError("");
        setLoadedAt(Date.now());
        setLoading(false);
      })
      .catch((e) => {
        if (seq !== reqSeqRef.current) return;
        setError(e instanceof Error ? e.message : String(e));
        setLoading(false);
      })
      .finally(() => {
        if (inFlightRef.current === seq) inFlightRef.current = 0;
        if (seq !== reqSeqRef.current) return;
        setRefreshing(false);
        if (pendingRefreshRef.current) {
          // 在途请求期间到达的事件刷新：结束后补一次（仍受最小间隔门控）。
          pendingRefreshRef.current = false;
          scheduleEventRefresh();
        }
      });
  };

  /** 合并事件风暴：最多预约一个定时器，到点后仍走最小间隔门控。 */
  const scheduleEventRefresh = () => {
    if (document.visibilityState !== "visible") return;
    if (eventTimerRef.current !== undefined) return;
    const delay = Math.max(0, MIN_FETCH_GAP_MS - (Date.now() - lastFetchRef.current));
    eventTimerRef.current = window.setTimeout(() => {
      eventTimerRef.current = undefined;
      if (document.visibilityState !== "visible") return;
      if (inFlightRef.current) {
        // 首屏/手动请求还在路上：标记一下，请求结束后由 finally 补刷，避免忙等。
        pendingRefreshRef.current = true;
        return;
      }
      load();
    }, delay);
  };

  /** 手动刷新：不受节流限制，但若已有请求在途则等待结果。 */
  const refreshNow = () => {
    if (inFlightRef.current) return;
    load({ manual: true, force: true });
  };

  // 任务切换：重置状态、拉一次、启动兜底轮询与 SSE/可见性监听。
  useEffect(() => {
    reqSeqRef.current += 1;
    inFlightRef.current = 0;
    lastFetchRef.current = 0;
    pendingRefreshRef.current = false;
    if (eventTimerRef.current !== undefined) {
      window.clearTimeout(eventTimerRef.current);
      eventTimerRef.current = undefined;
    }
    taskStampRef.current = taskUpdatedAt;
    setData(null);
    setError("");
    setLoading(true);
    setRefreshing(false);
    setLoadedAt(0);
    setFilter("all");
    load({ force: true });

    // 已结束任务不再兜底轮询（手动刷新 / 活动事件仍可用），避免给历史页打空请求。
    const poll = window.setInterval(() => {
      if (document.visibilityState !== "visible" || terminalRef.current) return;
      load();
    }, POLL_MS);

    const onVisibility = () => {
      if (document.visibilityState === "visible") scheduleEventRefresh();
    };
    const onActivity = (ev: Event) => {
      const detail = (ev as CustomEvent<{ id?: string; activity?: Activity }>).detail || {};
      if (detail.id !== taskId) return;
      const a = detail.activity;
      if (!a) {
        scheduleEventRefresh();
        return;
      }
      // 只看 kind/title，避免普通日志正文里的“问题”二字造成无谓刷新。
      if (ACTIVITY_HINT_RE.test(`${a.kind || ""} ${a.title || ""}`)) scheduleEventRefresh();
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("qsight:task-activity", onActivity);
    return () => {
      reqSeqRef.current += 1;
      inFlightRef.current = 0;
      pendingRefreshRef.current = false;
      window.clearInterval(poll);
      if (eventTimerRef.current !== undefined) {
        window.clearTimeout(eventTimerRef.current);
        eventTimerRef.current = undefined;
      }
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("qsight:task-activity", onActivity);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [taskId]);

  // 任务数据（updated_at）变化：合并到一次节流刷新；首次挂载/切换任务不重复请求。
  useEffect(() => {
    if (taskStampRef.current === taskUpdatedAt) return;
    taskStampRef.current = taskUpdatedAt;
    scheduleEventRefresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [taskUpdatedAt]);

  const view = useMemo(() => {
    if (!data) return null;
    const claimsByKey = new Map<string, QuestionAttemptClaim[]>();
    for (const c of data.attempt_claims || []) {
      const arr = claimsByKey.get(c.question_key);
      if (arr) arr.push(c);
      else claimsByKey.set(c.question_key, [c]);
    }
    const intentsByKey = new Map<string, QuestionAttemptIntent[]>();
    for (const it of data.attempt_intents || []) {
      const arr = intentsByKey.get(it.question_key);
      if (arr) arr.push(it);
      else intentsByKey.set(it.question_key, [it]);
    }
    const questions: QuestionView[] = (data.questions || []).map((q) => {
      const claims = claimsByKey.get(q.question_key) || [];
      const claimIds = new Set(claims.map((c) => c.intent_id));
      const others = (intentsByKey.get(q.question_key) || [])
        .filter((it) => !claimIds.has(it.intent_id));
      const attempts: AttemptRow[] = [
        ...claims.map(claimToRow),
        ...others.map(intentToRow),
      ];
      const intentIds = new Set<number>([
        ...claimIds,
        ...others.map((it) => it.intent_id),
      ]);
      const actionClaims = (data.action_claims || []).filter((c) =>
        (!!q.action_key && c.action_key === q.action_key)
        || intentIds.has(c.intent_id)
        || c.question_key === q.question_key);
      const locks = (data.object_locks || []).filter((l) =>
        intentIds.has(l.intent_id)
        || (!!q.action_key && l.action_key === q.action_key)
        || l.question_key === q.question_key);
      const waiters = (data.action_waiters || []).filter((w) =>
        w.question_key === q.question_key
        || (!!q.action_key && w.action_key === q.action_key));
      return {
        question: q,
        resolved: String(q.status || "").toLowerCase() === "resolved",
        attempts,
        claimCount: claims.length,
        queuedCount: others.filter((it) => it.attempt_state === "queued").length,
        actionClaims,
        locks,
        waiters,
      };
    });
    return {
      questions,
      open: questions.filter((q) => !q.resolved),
      resolved: questions.filter((q) => q.resolved),
    };
  }, [data]);

  // 页码派生：页码上限来自当前已加载数据；渲染前先夹一次，避免数据收缩时闪出一帧空页。
  const openTotal = view?.open.length ?? 0;
  const resolvedTotal = view?.resolved.length ?? 0;
  const openPageCount = Math.max(1, Math.ceil(openTotal / PAGE_SIZE));
  const resolvedPageCount = Math.max(1, Math.ceil(resolvedTotal / PAGE_SIZE));

  // 筛选变化或切换任务：两个分组都回到第一页。
  useEffect(() => {
    setOpenPage(1);
    setResolvedPage(1);
  }, [filter, taskId]);

  // 数据变化（轮询刷新、问题被解决/重开、筛选）导致条数收缩时，把页码夹回有效范围。
  useEffect(() => {
    setOpenPage((p) => Math.min(Math.max(1, p), openPageCount));
  }, [openPageCount]);
  useEffect(() => {
    setResolvedPage((p) => Math.min(Math.max(1, p), resolvedPageCount));
  }, [resolvedPageCount]);

  if (!data && loading) {
    return (
      <div className="stack">
        <Card title="调度看板">
          <div className="stack">
            <div className="skeleton" style={{ height: 14, width: "58%" }} />
            <div className="qb-stats">
              {[0, 1, 2, 3, 4, 5, 6].map((i) => (
                <div key={i} className="skeleton" style={{ height: 62 }} />
              ))}
            </div>
            <div className="skeleton" style={{ height: 104 }} />
            <div className="skeleton" style={{ height: 140 }} />
          </div>
        </Card>
      </div>
    );
  }

  if (!data && error) {
    return (
      <Card
        title="调度看板"
        extra={
          <button type="button" className="btn ghost qb-refresh" onClick={refreshNow} disabled={refreshing}>
            <Icon name="refresh" size={13} className={refreshing ? "qb-spin" : ""} /> 重试
          </button>
        }
      >
        <Empty
          icon="activity"
          title="调度看板加载失败"
          hint={error}
          action={
            <button type="button" className="btn ghost" onClick={refreshNow} disabled={refreshing}>
              <Icon name="refresh" size={13} /> 重新加载
            </button>
          }
        />
      </Card>
    );
  }

  if (!data || !view) return null;

  const counts = data.counts;
  const unavailable = data.available === false;
  const taskEnded = TERMINAL_TASK_STATUS.has(String(data.task_status || ""));
  const openQs = view.open;
  const resolvedQs = view.resolved;
  const openPageSafe = Math.min(Math.max(1, openPage), openPageCount);
  const resolvedPageSafe = Math.min(Math.max(1, resolvedPage), resolvedPageCount);
  const openShown = openQs.slice((openPageSafe - 1) * PAGE_SIZE, openPageSafe * PAGE_SIZE);
  const resolvedShown = resolvedQs.slice(
    (resolvedPageSafe - 1) * PAGE_SIZE,
    resolvedPageSafe * PAGE_SIZE,
  );
  const filterCount = (key: QuestionFilter) =>
    key === "all" ? counts.questions : key === "open" ? counts.open : counts.resolved;
  const historyCount = Math.max(0, (counts.attempt_intents_total || 0) - (counts.queued_attempts || 0));
  const stats = [
    { key: "open", label: "待解决问题", value: counts.open, icon: "search", tone: "open", sub: "仍需证据回答" },
    { key: "resolved", label: "已解决问题", value: counts.resolved, icon: "check", tone: "resolved", sub: "已有结论引用" },
    { key: "active", label: "进行中尝试", value: counts.active_attempts, icon: "activity", tone: "live", sub: "持有租约 / 收尾中" },
    { key: "queued", label: "排队中尝试", value: counts.queued_attempts, icon: "clock", tone: "warn", sub: "等待槽位或动作" },
    { key: "actions", label: "动作级租约", value: counts.action_claims, icon: "lock", tone: "", sub: "同动作只跑一次" },
    { key: "locks", label: "对象级写锁", value: counts.object_locks, icon: "shield", tone: "", sub: "同对象写操作互斥" },
    { key: "waiters", label: "动作等待者", value: counts.action_waiters, icon: "target", tone: "", sub: "等待动作释放" },
  ];
  const historyHint = (counts.attempt_intents_total || 0) > (counts.attempt_intents || 0);

  return (
    <div className="qb">
      <Card
        title="调度看板"
        extra={
          <div className="row wrap" style={{ gap: 8 }}>
            {taskEnded ? (
              <span className="chip chip-muted" title="任务已结束：显示只读历史，不再每 8 秒兜底轮询">
                任务已结束 · 只读历史
              </span>
            ) : null}
            <span
              className="chip chip-ok"
              title={`问题相关 SSE 活动到达时约每 ${MIN_FETCH_GAP_MS / 1000} 秒最多刷新一次；页面可见时每 ${POLL_MS / 1000} 秒兜底轮询`}
            >
              <Icon name="activity" size={13} /> 自动刷新
            </span>
            <button
              type="button"
              className="btn ghost qb-refresh"
              onClick={refreshNow}
              disabled={refreshing}
              aria-label="刷新问题与尝试"
            >
              <Icon name="refresh" size={13} className={refreshing ? "qb-spin" : ""} />
              {refreshing ? "刷新中…" : "刷新"}
            </button>
          </div>
        }
      >
        <div className="qb-help">
          <div className="qb-help-title"><Icon name="target" size={14} /> 这一页看什么</div>
          <div className="qb-help-intro">
            看任务当前在等哪些信息、哪些 worker 正在处理、哪些尝试在排队或等待锁。
            <b>进展页</b>看目标与成果概览，<b>本页</b>看执行明细（问题/尝试/租约/锁）。
          </div>
          <div className="qb-help-grid">
            <div><b>问题</b>：还要靠证据回答的信息缺口，回答后自动关闭。</div>
            <div><b>尝试</b>：worker 为回答问题执行的一条意图；同问题默认 1 路，停滞时自动开放第 2 路。</div>
            <div><b>租约 / 锁</b>：防止重复请求和并发写同一对象，是正常协调，不是报错。</div>
          </div>
        </div>
        <div className="qb-desc">
          同一问题最多 <b>max_parallel</b> 个并行尝试；完整 claim token 不会离开服务端，只显示前 6 位前缀；
          页面可见时每 {POLL_MS / 1000}s 自动刷新。
        </div>

        <div className="qb-stats" role="group" aria-label="问题与租约统计">
          {stats.map((s) => (
            <div key={s.key} className={`qb-stat ${s.tone}`}>
              <div className="qb-stat-k"><Icon name={s.icon} size={13} /> {s.label}</div>
              <div className="qb-stat-v num">{s.value}</div>
              <div className="qb-stat-d">{s.sub}</div>
            </div>
          ))}
        </div>

        <div className="qb-toolbar">
          <div className="qb-filter" role="group" aria-label="筛选问题">
            {([["all", "全部"], ["open", "待解决"], ["resolved", "已解决"]] as [QuestionFilter, string][]).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={filter === key ? "active" : ""}
                aria-pressed={filter === key}
                onClick={() => {
                  setFilter(key);
                  // 同步复位，避免切换筛选后先闪一帧旧页码再被 effect 拉回第 1 页。
                  setOpenPage(1);
                  setResolvedPage(1);
                }}
              >
                {label} {filterCount(key)}
              </button>
            ))}
          </div>
          <span className="qb-updated" title={loadedAt ? `最近成功刷新：${absTime(loadedAt)}` : ""}>
            最近更新：{loadedAt ? relTime(loadedAt) : "—"}
            {historyHint ? ` · 每问题最多显示最近 12 条排队 / 历史尝试（共 ${counts.attempt_intents_total} 条）` : ""}
          </span>
        </div>

        {unavailable ? (
          <div className="banner info" role="status" style={{ marginTop: 12 }}>
            <Icon name="shield" size={15} />
            <span>
              控制面数据暂不可用或读取不完整（旧库可能还没有调度表）。下面显示已读取到的部分；
              空列表不代表任务没有问题记录。
            </span>
          </div>
        ) : null}

        {error ? (
          <div className="banner" role="alert" style={{ marginTop: 12 }}>
            <Icon name="x" size={15} />
            <span style={{ flex: 1 }}>刷新失败：{error}{data ? "（显示上次成功数据）" : ""}</span>
            <button type="button" className="btn ghost" onClick={refreshNow} disabled={refreshing}>重试</button>
          </div>
        ) : null}
      </Card>

      {counts.questions === 0 ? (
        <Card title="调度看板">
          {unavailable ? (
            <Empty
              icon="shield"
              title="控制面数据暂不可用"
              hint="该任务暂时读不到调度表；稍后重试，或确认后端已完成 control-plane 初始化。"
              action={
                <button type="button" className="btn ghost" onClick={refreshNow} disabled={refreshing}>
                  <Icon name="refresh" size={13} /> 重试
                </button>
              }
            />
          ) : (
            <Empty
              icon="search"
              title="还没有问题记录"
              hint="任务开始规划后，每个信息问题、尝试租约、动作锁与等待者都会出现在这里。"
            />
          )}
        </Card>
      ) : (
        <div className="stack">
          {filter === "open" && openQs.length === 0 ? (
            <Card title="待解决问题（0）">
              <Empty
                icon="check"
              title="没有待解决的问题"
              hint="所有问题都已解决；切换到“已解决”查看结论引用、尝试与租约历史。"
              />
            </Card>
          ) : filter !== "resolved" ? (
            <Card
              title={`待解决问题（${openQs.length}）`}
              extra={<span className="chip"><Icon name="activity" size={12} /> {counts.open} 待解决</span>}
            >
              {openQs.length === 0 ? (
                <div className="qb-empty-line">当前没有待解决的问题。</div>
              ) : (
                <>
                  <div className="qb-list">
                    {openShown.map((v) => <QuestionCard key={v.question.question_key} view={v} />)}
                  </div>
                  <Pager
                    label="待解决问题"
                    page={openPageSafe}
                    pageCount={openPageCount}
                    total={openQs.length}
                    onPage={setOpenPage}
                  />
                </>
              )}
            </Card>
          ) : null}

          {filter === "resolved" && resolvedQs.length === 0 ? (
            <Card title="已解决问题（0）">
              <Empty
                icon="clock"
                title="还没有已解决的问题"
                hint="问题被事实或验证结果解决后会移到这里，并显示 resolved_by_ref。"
              />
            </Card>
          ) : filter !== "open" ? (
            <Card
              title={`已解决问题（${resolvedQs.length}）`}
              extra={<span className="chip chip-ok"><Icon name="check" size={12} /> {counts.resolved} 已解决</span>}
            >
              {resolvedQs.length === 0 ? (
                <div className="qb-empty-line">还没有已解决的问题。</div>
              ) : (
                <>
                  <div className="qb-list">
                    {resolvedShown.map((v) => <QuestionCard key={v.question.question_key} view={v} />)}
                  </div>
                  <Pager
                    label="已解决问题"
                    page={resolvedPageSafe}
                    pageCount={resolvedPageCount}
                    total={resolvedQs.length}
                    onPage={setResolvedPage}
                  />
                </>
              )}
            </Card>
          ) : null}
        </div>
      )}
    </div>
  );
}
