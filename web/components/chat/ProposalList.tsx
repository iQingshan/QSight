"use client";
/**
 * ProposalList：待确认提案置顶；已处理（applied/rejected/...）收进只读折叠区。
 * 三个区域（主对话页、Sidecar、历史）复用同一组件，确保写回确认交互一致。
 */
import type { ChatProposal } from "@/lib/chat-types";
import ProposalCard from "./ProposalCard";

export interface ProposalListProps {
  proposals: ChatProposal[];
  /** Sidecar 只读模式：隐藏所有确认/拒绝按钮。 */
  readOnly?: boolean;
  onConfirm?: (proposal: ChatProposal) => Promise<unknown> | unknown;
  onReject?: (proposal: ChatProposal) => Promise<unknown> | unknown;
  /** 待确认区最大高度；0/undefined 表示不限制。 */
  maxPendingHeight?: number;
  /** 是否显示已处理提案折叠区（默认显示）。 */
  showHistory?: boolean;
  historyLabel?: string;
}

function isPending(p: ChatProposal): boolean {
  return String(p.status || "pending").toLowerCase() === "pending";
}

function timeKey(v: string | undefined): number {
  if (!v) return 0;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : 0;
}

export default function ProposalList({
  proposals,
  readOnly = false,
  onConfirm,
  onReject,
  maxPendingHeight,
  showHistory = true,
  historyLabel = "已处理提案",
}: ProposalListProps) {
  if (!proposals.length) return null;
  const pending = proposals.filter(isPending).slice().sort((a, b) => timeKey(a.created_at) - timeKey(b.created_at));
  const processed = proposals
    .filter((p) => !isPending(p))
    .slice()
    .sort((a, b) => timeKey(b.decided_at ?? b.created_at) - timeKey(a.decided_at ?? a.created_at));

  return (
    <div className="u-display-grid u-gap-8px u-min-width-0px u-margin-top-6px" >
      {pending.length > 0 ? (
        <div className="u-display-grid u-gap-8px u-min-width-0px" >
          <div className="flex items-center u-gap-8px flex-wrap" >
            <span className="text-base fw-650">待确认提案（{pending.length}）</span>
            <span className="muted text-sm">
              写回主任务前需要你确认，不会静默执行
            </span>
            {readOnly ? (
              <span className="chip chip-warn text-2xs u-padding-1px-7px" >
                只读模式 · 暂不可写回
              </span>
            ) : null}
          </div>
          <div className="u-display-grid u-gap-8px u-min-width-0px"
            style={{ ...(maxPendingHeight && maxPendingHeight > 0
                ? { maxHeight: maxPendingHeight, overflowY: "auto", paddingRight: 2 }
                : {}) }}
          >
            {pending.map((p) => (
              <ProposalCard
                key={String(p.id)}
                proposal={p}
                readOnly={readOnly}
                onConfirm={onConfirm}
                onReject={onReject}
              />
            ))}
          </div>
        </div>
      ) : null}

      {processed.length > 0 && showHistory ? (
        <details>
          <summary className="muted text-sm u-cursor-pointer u-user-select-none" >
            {historyLabel}（{processed.length}）
          </summary>
          <div className="u-display-grid u-gap-8px u-margin-top-8px u-min-width-0px" >
            {processed.map((p) => (
              <ProposalCard key={String(p.id)} proposal={p} readOnly onConfirm={onConfirm} onReject={onReject} />
            ))}
          </div>
        </details>
      ) : null}
    </div>
  );
}
