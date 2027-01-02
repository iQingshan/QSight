"use client";

import { useState } from "react";
import type { ReactNode } from "react";
import { Card, Icon } from "@/components/ui";
import { testOast, toSettingsApiError } from "@/lib/settings-api";
import type { OastTestResult } from "@/lib/settings-api";

/** 后端 checks.name 固定值（task-12）：preflight / auth / dependency / register；这里再做一层别名兜底。 */
const CHECK_LABELS: Record<string, string> = {
  preflight: "公网 preflight（回调地址可达）",
  public_preflight: "公网 preflight（回调地址可达）",
  auth: "relay API Key 鉴权",
  relay_api_key: "relay API Key 鉴权",
  relay_auth: "relay API Key 鉴权",
  dependency: "Interactsh 依赖",
  register: "Interactsh 注册",
  provider: "provider 可用性",
};

function checkLabel(name: string): string {
  return CHECK_LABELS[name] ?? name;
}

function Notice({ tone, children }: { tone: "info" | "warn" | "bad"; children: ReactNode }) {
  const palette = tone === "info"
    ? { border: "var(--line-strong)", background: "var(--accent-soft)", color: "var(--text-2)" }
    : tone === "warn"
      ? { border: "var(--line)", background: "var(--warn-soft)", color: "var(--text-2)" }
      : { border: "var(--bad)", background: "var(--bad-soft)", color: "var(--bad)" };
  return (
    <div className="u-margin-top-8px u-padding-8px-10px u-border-radius-9px text-sm u-line-height-1-65 flex items-start u-gap-7px" style={{ border: `1px solid ${palette.border}`, background: palette.background, color: palette.color }}>
      <span className="inline-flex u-margin-top-2px u-flex-0-0-auto" >
        <Icon name={tone === "info" ? "bolt" : tone === "warn" ? "refresh" : "x"} size={13} />
      </span>
      <div className="u-min-width-0px" >{children}</div>
    </div>
  );
}

export interface OastTestCardProps {
  /** 草稿里的 oast_provider（可能尚未保存）。 */
  draftProvider: string;
  /** 已保存 / 当前生效的 oast_provider。 */
  savedProvider: string;
  /** 当前是否有未保存的草稿修改。 */
  dirty: boolean;
  /** 上次测试之后配置又被保存过。 */
  needsRetest: boolean;
  disabled?: boolean;
  /** 测试请求结束（无论成败）时通知父组件清除 needsRetest。 */
  onTested?: () => void;
  /** 测试请求进行中通知父组件（父级据此阻止并发保存，避免测试结果与配置版本错位）。 */
  onBusyChange?: (busy: boolean) => void;
}

/**
 * OAST 回连的“测试连接”卡片：POST /api/oast/test，展示分项 checks。
 * 注意：这里只展示结构化结果，不读 / 不打印任何密钥；测试失败（HTTP 200 + ok:false）与
 * 请求失败（4xx/5xx/网络）都会友好提示。
 */
export function OastTestCard({
  draftProvider, savedProvider, dirty, needsRetest, disabled = false, onTested, onBusyChange,
}: OastTestCardProps) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<OastTestResult | null>(null);
  const [error, setError] = useState("");
  const [ranAt, setRanAt] = useState<number | null>(null);

  const run = async () => {
    if (busy || disabled) return;
    setBusy(true);
    onBusyChange?.(true);
    setError("");
    try {
      const r = await testOast();
      setResult(r);
    } catch (e) {
      setResult(null);
      setError(toSettingsApiError(e).message || "测试请求失败");
    } finally {
      setRanAt(Date.now());
      setBusy(false);
      onBusyChange?.(false);
      onTested?.();
    }
  };

  const providerSwitched = draftProvider !== savedProvider;
  // 结果可能过期：保存过配置，或结果对应的 provider 已不是当前生效的 provider。
  const resultStale = result !== null && (
    needsRetest || (result.provider !== "" && savedProvider !== "" && result.provider !== savedProvider)
  );
  const passed = result ? result.checks.filter((c) => c.ok).length : 0;
  const ranText = ranAt ? new Date(ranAt).toLocaleTimeString("zh-CN", { hour12: false }) : "";

  return (
    <Card
      title="OAST 连接测试"
      extra={(
        <button
          type="button"
          className="button ghost"
          onClick={run}
          disabled={busy || disabled}
          title="调用 POST /api/oast/test，测试当前已保存的 OAST 配置（不会保存草稿）"
        >
          <Icon name={busy ? "refresh" : "bolt"} size={14} /> {busy ? "测试中…" : "测试连接"}
        </button>
      )}
    >
      <div className="text-base text-dim u-line-height-1-7" >
        测试当前<strong>已保存</strong>的 OAST 配置（不改动配置）：local 检查公网 preflight；
        relay 检查公网 preflight 与 relay API Key 鉴权；interactsh 检查依赖与注册。
      </div>

      <div className="row wrap u-gap-4px-10px u-margin-top-8px items-center" >
        <span className="muted text-sm" >当前生效 provider：</span>
        <span className="chip">{savedProvider || "（未设置）"}</span>
        {providerSwitched ? (
          <>
            <span className="muted text-sm" >草稿中已切换为：</span>
            <span className="chip chip-warn">{draftProvider || "（未设置）"}</span>
            <span className="muted text-sm" >（尚未保存）</span>
          </>
        ) : null}
      </div>

      <div className="hint text-sm u-margin-top-6px u-line-height-1-65" >
        切换 provider 或改动任何 OAST 字段后，请先保存、再重新测试连接；不同 provider 的检查项不同，
        切换 provider 后旧的测试结论不再适用。
      </div>

      {dirty ? (
        <Notice tone="info">
          当前有未保存的修改：测试使用的是<strong>已保存</strong>的配置；建议先保存，再点击“测试连接”。
        </Notice>
      ) : null}

      {needsRetest ? (
        <Notice tone="warn">
          配置已保存，之前的连接测试结果已过期；请重新点击“测试连接”确认新配置可用。
        </Notice>
      ) : null}

      {error ? (
        <Notice tone="bad">
          测试请求失败：{error}
          <span className="muted u-display-block u-margin-top-2px text-xs" >
            请确认后端已提供 POST /api/oast/test（OAST 管理路由），或查看后端日志。
          </span>
        </Notice>
      ) : null}

      {result ? (
        <>
          <div className="flex items-start u-gap-8px u-margin-top-10px u-padding-10px-12px u-border-radius-10px text-base u-line-height-1-6" style={{ border: `1px solid ${result.ok ? "var(--ok)" : "var(--bad)"}`, background: result.ok ? "var(--ok-soft)" : "var(--bad-soft)", color: result.ok ? "var(--ok)" : "var(--bad)" }}>
            <span className="inline-flex u-margin-top-1px u-flex-0-0-auto" >
              <Icon name={result.ok ? "check" : "x"} size={15} />
            </span>
            <div className="u-min-width-0px flex-1" >
              <div className="row wrap u-gap-6px justify-between" >
                <span className="fw-600" >
                  {result.ok ? "测试通过" : "测试失败"}
                  {result.provider ? ` · provider：${result.provider}` : ""}
                  {resultStale ? "（上次结果，可能已过期）" : ""}
                </span>
                {ranText ? <span className="muted text-xs text-muted" >测试于 {ranText}</span> : null}
              </div>
              {result.error ? (
                <div className="u-margin-top-4px text-sm text-bad u-word-break-break-word pre-wrap" >
                  {result.error}
                </div>
              ) : null}
            </div>
          </div>

          {result.checks.length > 0 ? (
            <div className="u-margin-top-10px" >
              <div className="muted text-sm u-margin-bottom-2px" >
                分项检查 · {passed}/{result.checks.length} 通过
              </div>
              {result.checks.map((c, i) => (
                <div
                  key={`${c.name}-${i}`}
                  className="row items-start u-gap-8px u-padding-8px-0"
                  style={{ borderBottom: i === result.checks.length - 1 ? "none" : "1px solid var(--line)" }}
                >
                  <span className="inline-flex u-margin-top-2px u-flex-0-0-auto" style={{ color: c.ok ? "var(--ok)" : "var(--bad)" }}>
                    <Icon name={c.ok ? "check" : "x"} size={14} />
                  </span>
                  <div className="u-min-width-0px flex-1" >
                    <div className="row wrap u-gap-6px items-center" >
                      <span className="text-base u-font-weight-550" >{checkLabel(c.name)}</span>
                      {checkLabel(c.name) !== c.name ? (
                        <span className="mono muted text-xs" >{c.name}</span>
                      ) : null}
                      <span className={`chip ${c.ok ? "chip-ok" : "chip-bad"}`}>{c.ok ? "通过" : "失败"}</span>
                    </div>
                    {c.detail ? (
                      <div className="muted text-sm u-margin-top-3px u-line-height-1-65 pre-wrap u-word-break-break-word" >
                        {c.detail}
                      </div>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="muted text-sm u-margin-top-8px" >
              本次响应未包含分项检查结果（checks 为空）。
            </div>
          )}
        </>
      ) : null}
    </Card>
  );
}
