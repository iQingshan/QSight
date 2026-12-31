/** 统一的 finding 复核状态展示。
 *
 * `not_reproduced` 是自动复核未通过（仍保留证据与审计），
 * `discarded` 是显式/人工丢弃；两者都不应再显示成同一个“已丢弃”。
 */
export type FindingStatusLike = { verify_state?: string | null } | null | undefined;

export function findingVerifyState(f: FindingStatusLike): string {
  const state = String(f?.verify_state || "candidate").toLowerCase();
  if (state === "verified" || state === "not_reproduced" || state === "discarded") {
    return state;
  }
  return "candidate";
}

export function findingVerifyLabel(f: FindingStatusLike): string {
  switch (findingVerifyState(f)) {
    case "verified":
      return "已确认";
    case "not_reproduced":
      return "未复现";
    case "discarded":
      return "已丢弃";
    default:
      return "候选";
  }
}

export function findingVerifyChipClass(f: FindingStatusLike): string {
  switch (findingVerifyState(f)) {
    case "verified":
      return "chip-ok";
    case "not_reproduced":
    case "discarded":
      return "chip-muted";
    default:
      return "chip-warn";
  }
}
