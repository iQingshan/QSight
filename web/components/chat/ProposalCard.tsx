"use client";
/**
 * ProposalCard：副作用的唯一入口。
 * 任何写回主任务的动作（创建任务 / 控制任务 / 提示 / 子漏洞 / 新证据 …）都必须：
 *   1) 卡片明确标注“将写回主任务”；
 *   2) 用户点击“确认写回”后进入二次确认框；
 *   3) 再点“确认写回主任务”才调用 onConfirm → POST /api/chat/proposals/{id}/confirm。
 * 只读模式（Sidecar read）下不渲染任何确认/拒绝按钮；applied/rejected 只读。
 */
import { useEffect, useState, type CSSProperties } from "react";
import { Icon, absTime, relTime } from "@/components/ui";
import { errorText } from "@/lib/chat-api";
import type { ChatProposal } from "@/lib/chat-types";

export interface ProposalCardProps {
  proposal: ChatProposal;
  readOnly?: boolean;
  onConfirm?: (proposal: ChatProposal) => Promise<unknown> | unknown;
  onReject?: (proposal: ChatProposal) => Promise<unknown> | unknown;
}

const KIND_LABEL: Record<string, string> = {
  create_task: "创建任务",
  new_task: "创建任务",
  control_task: "控制任务",
  add_hint: "补充提示",
  hint: "补充提示",
  sub_finding: "新增子漏洞",
  new_evidence: "写回漏洞证据",
  record_experience: "记录经验",
};

const KIND_ICON: Record<string, string> = {
  create_task: "plus",
  new_task: "plus",
  control_task: "bolt",
  add_hint: "chat",
  hint: "chat",
  sub_finding: "bug",
  new_evidence: "shield",
  record_experience: "file",
};

const ACTION_LABEL: Record<string, string> = {
  pause: "暂停",
  resume: "恢复",
  stop: "停止",
  cancel: "取消",
};

function actionLabel(action: unknown): string {
  const a = String(action ?? "").toLowerCase();
  return ACTION_LABEL[a] || String(action ?? "") || "未知动作";
}

export function proposalKindLabel(kind: string | undefined | null): string {
  const k = String(kind || "").toLowerCase();
  return KIND_LABEL[k] || kind || "提案";
}

export function proposalKindIcon(kind: string | undefined | null): string {
  const k = String(kind || "").toLowerCase();
  return KIND_ICON[k] || "bolt";
}

function text(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

function listText(v: unknown): string {
  if (Array.isArray(v)) return v.map((x) => text(x)).filter(Boolean).join(", ");
  return text(v);
}

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return s.slice(0, Math.max(0, max - 1)) + "…";
}

function idText(v: unknown): string {
  if (v === null || v === undefined || v === "") return "";
  const s = text(v);
  return /^\d+$/.test(s) ? `#${s}` : s;
}

interface Row {
  k: string;
  v: string;
  pre?: boolean;
}

function rowsOf(proposal: ChatProposal): Row[] {
  const pl = proposal.payload || {};
  const kind = String(proposal.kind || "").toLowerCase();
  const rows: Row[] = [];
  const add = (k: string, v: string, pre = false) => {
    const val = String(v ?? "").trim();
    if (val) rows.push({ k, v: val, pre });
  };
  switch (kind) {
    case "create_task":
    case "new_task":
      add("标题", text(pl.title));
      add("目标", text(pl.goal ?? pl.objective ?? pl.description), true);
      add("授权范围", listText(pl.scope ?? pl.scopes));
      add("成功标准", text(pl.success_criteria));
      add("模式", text(pl.mode));
      break;
    case "control_task":
      add("任务", idText(pl.task_id));
      add("动作", `${actionLabel(pl.action)}${pl.action && actionLabel(pl.action) !== text(pl.action) ? `（${text(pl.action)}）` : ""}`);
      add("说明", text(pl.reason ?? pl.message));
      break;
    case "add_hint":
    case "hint":
      add("任务", idText(pl.task_id));
      add("提示", text(pl.message ?? pl.hint ?? pl.text), true);
      if (pl.resume !== undefined) add("随后恢复任务", pl.resume === true || pl.resume === "true" ? "是（resume）" : "否（不自动 resume）");
      break;
    case "sub_finding":
      add("任务", idText(pl.task_id));
      add("父漏洞", idText(pl.parent_finding_id ?? pl.parent_id));
      add("标题", text(pl.title));
      add("等级", text(pl.severity));
      add("证据", text(pl.evidence), true);
      break;
    case "new_evidence":
      add("漏洞", idText(pl.finding_id));
      add("证据", text(pl.evidence), true);
      add("流量引用", listText(pl.traffic_refs ?? pl.refs));
      break;
    case "record_experience":
      add("标题", text(pl.title));
      add("内容", text(pl.body ?? pl.content), true);
      add("标签", listText(pl.tags));
      break;
    default: {
      const entries = Object.entries(pl);
      for (const [k, v] of entries.slice(0, 10)) {
        const val = text(v);
        if (val) rows.push({ k, v: val, pre: val.length > 80 || (typeof v === "object" && v !== null) });
      }
      break;
    }
  }
  return rows;
}

export function proposalTitle(proposal: ChatProposal): string {
  const t = (proposal.title || "").trim();
  if (t) return t;
  const pl = proposal.payload || {};
  const kind = String(proposal.kind || "").toLowerCase();
  switch (kind) {
    case "create_task":
    case "new_task":
      return `创建任务：${truncate(text(pl.title ?? pl.goal) || "新任务", 60)}`;
    case "control_task":
      return `${actionLabel(pl.action)}任务 ${text(pl.task_id) || "?"}`;
    case "add_hint":
    case "hint":
      return `为任务 ${text(pl.task_id) || "?"} 补充提示`;
    case "sub_finding":
      return `新增子漏洞：${truncate(text(pl.title) || "未命名", 60)}`;
    case "new_evidence":
      return `向漏洞 ${idText(pl.finding_id) || "?"} 写回证据`;
    case "record_experience":
      return `记录经验：${truncate(text(pl.title) || "未命名", 50)}`;
    default:
      return `${proposalKindLabel(proposal.kind)}提案`;
  }
}

export function proposalSummary(proposal: ChatProposal): string {
  const s = (proposal.summary || "").trim();
  if (s) return s;
  const pl = proposal.payload || {};
  const kind = String(proposal.kind || "").toLowerCase();
  switch (kind) {
    case "create_task":
    case "new_task":
      return truncate(text(pl.goal), 200);
    case "control_task":
      return `对任务 ${text(pl.task_id)} 执行「${actionLabel(pl.action)}」`;
    case "add_hint":
    case "hint":
      return truncate(text(pl.message ?? pl.hint), 200);
    case "sub_finding":
      return truncate([text(pl.severity), text(pl.title)].filter(Boolean).join(" · "), 200);
    case "new_evidence":
      return truncate(text(pl.evidence), 200);
    case "record_experience":
      return truncate(text(pl.body ?? pl.title), 200);
    default:
      return "";
  }
}

export interface ProposalImpact {
  target: string;
  detail: string;
}

/** 二次确认框里的影响说明：明确写出会写回主任务以及具体后果。 */
export function proposalImpact(proposal: ChatProposal): ProposalImpact {
  const pl = proposal.payload || {};
  const kind = String(proposal.kind || "").toLowerCase();
  const taskId = text(pl.task_id) || "?";
  switch (kind) {
    case "create_task":
    case "new_task": {
      const title = text(pl.title ?? pl.goal) || "新任务";
      const scope = listText(pl.scope ?? pl.scopes);
      return {
        target: "将写回主任务：创建并启动新任务",
        detail: `确认后立即创建任务「${truncate(title, 60)}」并开始执行；授权范围：${scope || "（未提供，请留意）"}。`,
      };
    }
    case "control_task":
      return {
        target: `将写回主任务：${actionLabel(pl.action)}任务 ${taskId}`,
        detail: `确认后立即对任务 ${taskId} 执行「${actionLabel(pl.action)}」，将改变/中断主任务的当前运行状态。`,
      };
    case "add_hint":
    case "hint": {
      const resume = pl.resume === true || pl.resume === "true";
      return {
        target: `将写回主任务：给任务 ${taskId} 补充提示`,
        detail: `确认后把该提示写入任务 ${taskId} 的下一轮规划${resume ? "，并按提案恢复（resume）该任务" : "（不会自动 resume 已暂停的任务）"}。`,
      };
    }
    case "sub_finding": {
      const parent = idText(pl.parent_finding_id ?? pl.parent_id);
      return {
        target: `将写回主任务：在任务 ${taskId} 下新增子漏洞`,
        detail: `确认后新增漏洞「${truncate(text(pl.title) || "未命名", 60)}」${parent ? `（父漏洞 ${parent}）` : ""}并写入主任务的发现列表；新漏洞保持候选状态，不会被自动标记为已确认。`,
      };
    }
    case "new_evidence":
      return {
        target: `将写回主任务：向漏洞 ${idText(pl.finding_id) || "?"} 追加证据`,
        detail: "确认后把该证据写回漏洞并记入主任务；原有证据与验证状态不会被静默改写。",
      };
    case "record_experience":
      return { target: "将写入经验库", detail: "确认后把这条经验写入知识库，供后续任务检索复用。" };
    default:
      return { target: "将写回主任务并立即生效", detail: `确认后将应用该「${proposalKindLabel(proposal.kind)}」提案。` };
  }
}

function statusMeta(status: string | undefined | null): { label: string; cls: string } {
  switch (String(status || "").toLowerCase()) {
    case "pending":
      return { label: "待确认", cls: "chip chip-warn" };
    case "applied":
      return { label: "已应用", cls: "chip chip-ok" };
    case "confirmed":
      return { label: "已确认", cls: "chip chip-ok" };
    case "rejected":
      return { label: "已拒绝", cls: "chip chip-muted" };
    case "cancelled":
    case "canceled":
      return { label: "已取消", cls: "chip chip-muted" };
    case "expired":
      return { label: "已过期", cls: "chip chip-muted" };
    case "failed":
    case "error":
      return { label: "应用失败", cls: "chip bad" };
    default:
      return { label: status || "未知", cls: "chip" };
  }
}

const PRE_ROW_STYLE: CSSProperties = {
  margin: 0,
  padding: "7px 9px",
  borderRadius: 8,
  border: "1px solid var(--line)",
  background: "var(--surface)",
  fontFamily: "var(--mono)",
  lineHeight: 1.55,
  whiteSpace: "pre-wrap",
  overflowWrap: "anywhere",
  maxHeight: 150,
  overflowY: "auto",
};

export default function ProposalCard({ proposal, readOnly = false, onConfirm, onReject }: ProposalCardProps) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState<"" | "confirm" | "reject">("");
  const [err, setErr] = useState("");
  const status = String(proposal.status || "pending").toLowerCase();
  const pending = status === "pending";
  const meta = statusMeta(status);
  const kindLabel = proposalKindLabel(proposal.kind);
  const title = proposalTitle(proposal);
  const summary = proposalSummary(proposal);
  const rows = rowsOf(proposal);
  const impact = proposalImpact(proposal);
  const hasConfirm = typeof onConfirm === "function";
  const hasReject = typeof onReject === "function";
  const canAct = pending && !readOnly && (hasConfirm || hasReject);

  useEffect(() => {
    if (!pending) {
      setConfirming(false);
      setErr("");
    }
  }, [pending]);

  const doConfirm = async () => {
    if (busy || !hasConfirm) return;
    setBusy("confirm");
    setErr("");
    try {
      await onConfirm?.(proposal);
      setConfirming(false);
    } catch (e) {
      setErr(errorText(e, "写回失败"));
    } finally {
      setBusy("");
    }
  };

  const doReject = async () => {
    if (busy || !hasReject) return;
    setBusy("reject");
    setErr("");
    try {
      await onReject?.(proposal);
      setConfirming(false);
    } catch (e) {
      setErr(errorText(e, "拒绝失败"));
    } finally {
      setBusy("");
    }
  };

  const appliedRef = proposal.applied_ref;

  return (
    <div className="u-border-radius-11px u-padding-10px-12px u-display-grid u-gap-8px u-min-width-0px"
      data-proposal-id={String(proposal.id ?? "")}
      data-proposal-kind={proposal.kind || ""}
      data-proposal-status={status}
      style={{ border: `1px solid ${pending ? "var(--accent)" : "var(--line)"}`, background: pending ? "var(--surface-2)" : "var(--surface)", opacity: status === "rejected" || status === "cancelled" || status === "expired" ? 0.82 : 1 }}
    >
      <div className="flex items-center u-gap-7px flex-wrap u-min-width-0px" >
        <span className="inline-flex flex-shrink-0" style={{ color: pending ? "var(--accent)" : "var(--muted)" }}>
          <Icon name={proposalKindIcon(proposal.kind)} size={14} />
        </span>
        <span className="text-base fw-650 u-overflow-wrap-anywhere u-min-width-0px" >{title}</span>
        <span className="chip text-2xs u-padding-1px-7px flex-shrink-0" >
          {kindLabel}
        </span>
        <span className={`${meta.cls} text-2xs u-padding-1px-7px flex-shrink-0`} >
          {meta.label}
        </span>
        {proposal.created_at ? (
          <span className="muted text-2xs u-margin-left-auto flex-shrink-0"  title={absTime(proposal.created_at)}>
            {relTime(proposal.created_at)}
          </span>
        ) : null}
      </div>

      {summary && summary !== title ? (
        <div className="text-base text-dim u-line-height-1-6 pre-wrap u-overflow-wrap-anywhere" >{summary}</div>
      ) : null}

      {rows.length > 0 ? (
        <div className="u-display-grid u-gap-5px u-min-width-0px" >
          {rows.map((r, i) => (
            <div key={`${r.k}-${i}`} className="text-sm u-display-grid u-grid-template-columns-78px-minmax-0-1fr u-gap-8px u-align-items-start" >
              <div className="muted text-sm u-line-height-1-6" >
                {r.k}
              </div>
              {r.pre ? (
                <pre className="text-sm" style={PRE_ROW_STYLE}>{r.v}</pre>
              ) : (
                <div className="pre-wrap u-overflow-wrap-anywhere u-line-height-1-6" >{r.v}</div>
              )}
            </div>
          ))}
        </div>
      ) : null}

      {!pending && status !== "pending" ? (
        <div  className="muted text-sm flex u-gap-10px items-center flex-wrap">
          <span className="inline-flex items-center u-gap-4px" >
            <Icon name={status === "rejected" || status === "cancelled" || status === "expired" ? "x" : "check"} size={12} />
            {status === "rejected" ? "已拒绝，未写回主任务" : status === "applied" || status === "confirmed" ? "已写回主任务" : meta.label}
          </span>
          {appliedRef ? (
            <span className="mono text-xs u-overflow-wrap-anywhere" >
              写回引用：{appliedRef}
            </span>
          ) : null}
          {proposal.decided_at ? (
            <span title={absTime(proposal.decided_at)} className="text-xs">
              处理于 {relTime(proposal.decided_at)}
            </span>
          ) : null}
        </div>
      ) : null}

      {pending && readOnly ? (
        <div className="muted text-sm u-line-height-1-6 flex items-start u-gap-5px" >
          <span className="u-margin-top-1px inline-flex" >
            <Icon name="lock" size={12} />
          </span>
          <span>
            只读模式：当前不显示写回按钮。切换到「行动」并二次确认后，才可在此确认写回主任务；行动结果先进入旁路草稿，写回需要再次确认。
          </span>
        </div>
      ) : null}

      {canAct && confirming ? (
        <div className="u-border-1px-solid-var-warn u-background-var-warn-soft u-border-radius-9px u-padding-9px-10px u-display-grid u-gap-7px u-min-width-0px"

        >
          <div className="text-base fw-650 text-warn flex items-center gap-6">
            <Icon name="shield" size={13} /> {impact.target}，请再次确认
          </div>
          <div className="text-sm text-default u-line-height-1-65 u-overflow-wrap-anywhere" >{impact.detail}</div>
          <div className="flex u-gap-8px flex-wrap items-center" >
            {hasConfirm ? (
              <button type="button" className="primary text-sm u-padding-6px-11px" onClick={doConfirm} disabled={!!busy} >
                {busy === "confirm" ? "写回中…" : "确认写回主任务"}
              </button>
            ) : null}
            <button type="button" className="ghost text-sm u-padding-6px-11px" onClick={() => { setConfirming(false); setErr(""); }} disabled={!!busy} >
              取消
            </button>
          </div>
        </div>
      ) : null}

      {canAct && !confirming ? (
        <div className="flex u-gap-8px items-center flex-wrap" >
          <span className="muted text-sm inline-flex items-center gap-4">
            <Icon name="shield" size={12} /> 写回主任务前需二次确认，不会静默执行
          </span>
          <span className="flex-1"  />
          {hasReject ? (
            <button type="button" className="ghost text-sm u-padding-6px-11px" onClick={doReject} disabled={!!busy} >
              {busy === "reject" ? "拒绝中…" : "拒绝"}
            </button>
          ) : null}
          {hasConfirm ? (
            <button type="button" className="primary text-sm u-padding-6px-11px" onClick={() => { setErr(""); setConfirming(true); }} disabled={!!busy} >
              确认写回…
            </button>
          ) : null}
        </div>
      ) : null}

      {err ? (
        <div role="alert" className="text-sm text-bad u-line-height-1-55 u-overflow-wrap-anywhere" >
          {err}
        </div>
      ) : null}
    </div>
  );
}
