"use client";
/**
 * CitationChip：助手回复里的引用小标签。显示 kind / ref / label，点击回调 onCitation。
 */
import type { CSSProperties } from "react";
import { Icon } from "@/components/ui";
import type { ChatCitation } from "@/lib/chat-types";

export interface CitationChipProps {
  citation: ChatCitation;
  onCitation?: (citation: ChatCitation) => void;
  style?: CSSProperties;
}

const KIND_LABEL: Record<string, string> = {
  finding: "漏洞",
  sub_finding: "子漏洞",
  vuln: "漏洞",
  task: "任务",
  traffic: "流量",
  exchange: "请求",
  evidence: "证据",
  fact: "事实",
  asset: "资产",
  proof: "证明",
  file: "文件",
  knowledge: "知识",
  experience: "经验",
  message: "消息",
  hint: "提示",
  activity: "活动",
  tool: "工具",
  ref: "引用",
};

export function citationKindLabel(kind: string | undefined | null): string {
  const k = String(kind || "").toLowerCase();
  return KIND_LABEL[k] || kind || "引用";
}

export function citationKindIcon(kind: string | undefined | null): string {
  const k = String(kind || "").toLowerCase();
  if (k === "finding" || k === "sub_finding" || k === "vuln") return "bug";
  if (k === "task") return "target";
  if (k === "traffic" || k === "exchange") return "server";
  if (k === "tool" || k === "hint" || k === "activity") return "bolt";
  if (k === "proof" || k === "evidence") return "shield";
  return "file";
}

function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, Math.max(0, max - 1)) + "…" : s;
}

export default function CitationChip({ citation, onCitation, style }: CitationChipProps) {
  const kind = citation.kind || "ref";
  const kindLabel = citationKindLabel(kind);
  const ref = citation.ref || "";
  const label = citation.label || "";
  const title = [`${kind}${ref ? ` · ${ref}` : ""}${label ? ` · ${label}` : ""}`, "点击查看引用详情"].join("\n");
  const clickable = typeof onCitation === "function";
  return (
    <button
      type="button"
      className="chip text-xs u-padding-2px-8px u-gap-4px u-max-width-100 u-min-width-0px u-background-var-surface-2"
      title={title}
      onClick={() => onCitation?.(citation)}
      style={{ cursor: clickable ? "pointer" : "default", ...style }}
    >
      <Icon name={citationKindIcon(kind)} size={11} />
      <span className="fw-600 flex-shrink-0" >{kindLabel}</span>
      {ref ? (
        <span className="mono text-2xs u-opacity-0-78 flex-shrink-0 u-max-width-120px u-overflow-hidden u-text-overflow-ellipsis nowrap" >
          {truncate(ref, 22)}
        </span>
      ) : null}
      {label && label !== ref ? (
        <span className="u-overflow-hidden u-text-overflow-ellipsis nowrap u-max-width-180px u-opacity-0-9" >
          · {truncate(label, 30)}
        </span>
      ) : null}
    </button>
  );
}
