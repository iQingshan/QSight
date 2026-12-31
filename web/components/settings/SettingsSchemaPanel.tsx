"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Card, Empty, Icon, useToast } from "@/components/ui";
import {
  getSettingsSchema,
  saveSettingsPatch,
  settingKeyFromEnvName,
  toSettingsApiError,
} from "@/lib/settings-api";
import type {
  SettingsField,
  SettingsFieldError,
  SettingsGroup,
  SettingsSavePayload,
  SettingsSchema,
  SettingsTab,
} from "@/lib/settings-api";
import { SettingsConfirmDialog } from "./SettingsConfirmDialog";
import type { ConfirmDialogData } from "./SettingsConfirmDialog";
import { SettingsFieldRow } from "./SettingsField";
import { OastTestCard } from "./OastTestCard";
import { SaveOutcomeView, summarizeSaveResult } from "./SettingsResultView";
import type { SaveOutcome } from "./SettingsResultView";
import {
  coerceDraft,
  describeChange,
  describeReset,
  draftFromBaseline,
  draftFromValue,
  getDraftValue,
  isFieldDirty,
} from "./settings-draft";
import type { ChangeItem, DraftMap, DraftValue } from "./settings-draft";

const TAB_TITLE: Record<SettingsTab, string> = {
  security: "安全与沙箱",
  runtime: "运行参数",
  oast: "OAST 回连",
};

type SaveAction =
  | { kind: "save"; values: Record<string, unknown>; keys: string[] }
  | { kind: "reset"; keys: string[] };

export interface SettingsSchemaPanelProps {
  tab: SettingsTab;
  /** 草稿是否有未保存修改（用于左侧导航的小圆点）。 */
  onDirtyChange?: (dirty: boolean) => void;
}

/**
 * schema 驱动的设置面板（security / runtime / oast 三个 tab 各挂一个，隐藏时保持挂载以保留草稿）。
 *
 * 状态模型：
 *  - baseline：服务端当前值（每次保存 / 恢复默认成功后重新 GET schema 刷新）；
 *  - draft：用户输入（数字用字符串，保存时转换；空数字是校验错误，不会变 0）；
 *  - dirty：只包含真正变化的字段，PUT 只带 dirty 的 values；
 *  - reset：按组 / 密钥字段恢复默认时单独走 `reset` 数组，二次确认后立即提交。
 *
 * 保存失败（422 / 网络）时不清空草稿：字段错误 inline 展示并自动展开高级项 + 滚动定位。
 * secret 字段：draft / baseline 恒为 ""，只保留 configured 标记；真实密钥不进入前端状态。
 */
export default function SettingsSchemaPanel({ tab, onDirtyChange }: SettingsSchemaPanelProps) {
  const { push } = useToast();
  const isOast = tab === "oast";

  const [schema, setSchema] = useState<SettingsSchema | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [baseline, setBaseline] = useState<Record<string, unknown>>({});
  const [draft, setDraft] = useState<DraftMap>({});
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [outcome, setOutcome] = useState<SaveOutcome | null>(null);
  const [saving, setSaving] = useState(false);
  // 默认简洁模式：只显示常用项；高级项由顶部一个开关统一展开，不再每组各自展开。
  const [showAll, setShowAll] = useState(false);
  const [scrollTarget, setScrollTarget] = useState<{ key: string; n: number } | null>(null);
  const [confirmData, setConfirmData] = useState<ConfirmDialogData | null>(null);
  const [pendingAction, setPendingAction] = useState<SaveAction | null>(null);
  const [oastNeedsRetest, setOastNeedsRetest] = useState(false);
  const [oastTesting, setOastTesting] = useState(false);

  const draftRef = useRef<DraftMap>({});
  const schemaRef = useRef<SettingsSchema | null>(null);
  const savingRef = useRef(false);
  const oastTestingRef = useRef(false);
  const loadSeqRef = useRef(0);
  const onDirtyRef = useRef(onDirtyChange);

  useEffect(() => { onDirtyRef.current = onDirtyChange; }, [onDirtyChange]);

  const groups = useMemo(() => {
    const list = (schema?.groups ?? []).filter((g) => g.tab === tab);
    return [...list].sort((a, b) => a.order - b.order);
  }, [schema, tab]);
  const fields = useMemo(() => groups.flatMap((g) => g.fields), [groups]);
  const advancedCount = useMemo(() => fields.filter((f) => f.advanced).length, [fields]);
  const basicCount = Math.max(0, fields.length - advancedCount);
  const visibleGroups = useMemo(
    () => groups
      .map((g) => ({
        ...g,
        fields: showAll ? g.fields : g.fields.filter((f) => !f.advanced),
      }))
      .filter((g) => g.fields.length > 0),
    [groups, showAll],
  );
  const fieldByKey = useMemo(() => {
    const map = new Map<string, SettingsField>();
    for (const f of fields) map.set(f.key, f);
    return map;
  }, [fields]);
  const fieldKeys = useMemo(() => new Set(fields.map((f) => f.key)), [fields]);

  const dirtyKeys = useMemo(
    () => fields
      .filter((f) => isFieldDirty(f, baseline[f.key], getDraftValue(f, draft)))
      .map((f) => f.key),
    [fields, baseline, draft],
  );
  const dirtyKeySet = useMemo(() => new Set(dirtyKeys), [dirtyKeys]);
  const dirtyCount = dirtyKeys.length;
  const hasDirty = dirtyCount > 0;
  const hiddenDirty = useMemo(
    () => (showAll ? 0 : fields.filter((f) => f.advanced && dirtyKeySet.has(f.key)).length),
    [fields, showAll, dirtyKeySet],
  );

  useEffect(() => {
    onDirtyRef.current?.(hasDirty);
  }, [hasDirty]);

  // 校验失败 / 保存失败后滚动定位到第一个出错字段（高级项会先展开再定位）。
  useEffect(() => {
    if (!scrollTarget) return;
    const el = typeof document !== "undefined"
      ? document.getElementById(`settings-field-${scrollTarget.key}`)
      : null;
    if (el) {
      try {
        el.scrollIntoView({ behavior: "smooth", block: "center" });
      } catch {
        el.scrollIntoView();
      }
      const control = el.querySelector<HTMLElement>("input, select, textarea");
      if (control) {
        try { control.focus({ preventScroll: true }); } catch { /* 忽略聚焦失败 */ }
      }
    }
    setScrollTarget(null);
  }, [scrollTarget]);

  /** 用一份新 schema 重建 baseline + draft；keepKeys 中已有草稿的字段保留用户输入。 */
  const applySchema = (next: SettingsSchema, keepKeys?: Set<string>) => {
    const nextFields = next.groups.flatMap((g) => g.fields);
    const nextBaseline: Record<string, unknown> = {};
    const nextDraft: DraftMap = {};
    for (const f of nextFields) {
      nextBaseline[f.key] = f.secret ? "" : f.value;
      nextDraft[f.key] = f.secret ? "" : draftFromValue(f, f.value);
    }
    if (keepKeys && keepKeys.size > 0) {
      const prev = draftRef.current;
      for (const f of nextFields) {
        if (keepKeys.has(f.key) && Object.prototype.hasOwnProperty.call(prev, f.key)) {
          nextDraft[f.key] = prev[f.key];
        }
      }
    }
    schemaRef.current = next;
    draftRef.current = nextDraft;
    setSchema(next);
    setBaseline(nextBaseline);
    setDraft(nextDraft);
  };

  const loadSchema = async (mode: "initial" | "retry") => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    if (mode === "retry") setLoadError("");
    try {
      const next = await getSettingsSchema();
      if (seq !== loadSeqRef.current) return;
      applySchema(next);
      setFieldErrors({});
      setSaveError("");
      if (mode === "retry") setOutcome(null);
      setLoadError("");
    } catch (e) {
      if (seq !== loadSeqRef.current) return;
      setLoadError(toSettingsApiError(e).message || "读取配置 schema 失败");
    } finally {
      if (seq === loadSeqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    void loadSchema("initial");
    // 只在面板挂载时读取一次；之后由保存 / 恢复默认后的刷新来更新。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const markDraft = (next: DraftMap) => {
    draftRef.current = next;
    setDraft(next);
  };

  const handleChange = (key: string, value: DraftValue) => {
    markDraft({ ...draftRef.current, [key]: value });
    setFieldErrors((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
    setSaveError("");
    setOutcome(null);
  };

  /**
   * 把字段级错误落到 state：当前 tab 认识的 key → inline + 自动展开高级项 + 定位；
   * 其它（顶层错误 / 不在本 tab 的 key）返回给调用方拼进 banner。
   */
  const applyFieldErrors = (errors: SettingsFieldError[]) => {
    const map: Record<string, string> = {};
    const extra: string[] = [];
    for (const item of errors) {
      const key = (item.key || "").trim();
      const msg = (item.message || "").trim() || "无效的值";
      if (key && fieldKeys.has(key)) {
        if (!map[key]) map[key] = msg;
      } else {
        extra.push(key ? `${key}：${msg}` : msg);
      }
    }
    setFieldErrors(map);

    // 错误落在被收起的高级项上时，先展开全部配置，保证字段可见、可修正。
    if (fields.some((f) => f.advanced && map[f.key])) setShowAll(true);
    const firstKey = fields.find((f) => map[f.key])?.key;
    if (firstKey) setScrollTarget({ key: firstKey, n: Date.now() });

    return { extra, knownCount: Object.keys(map).length };
  };

  /** 真正的保存 / 恢复默认请求；成功后重新读取 schema，失败保留草稿并定位错误。 */
  const runSave = async (action: SaveAction) => {
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setSaveError("");
    setFieldErrors({});
    setOutcome(null);

    const valueKeys = action.kind === "save" ? action.keys : [];
    const resetKeys = action.kind === "reset" ? action.keys : [];
    const sentKeys = [...valueKeys, ...resetKeys];
    const payload: SettingsSavePayload = action.kind === "save"
      ? { values: action.values }
      : { reset: resetKeys };
    const prefix = action.kind === "reset" ? "恢复默认失败" : "保存失败";

    try {
      const result = await saveSettingsPatch(payload);

      if (result.ok === false) {
        // 200 但后端明确 ok=false：不刷新，草稿全部保留。
        setSaveError(`${prefix}：后端返回 ok=false，修改未生效；草稿已保留，请查看详情后重试。`);
        if (result.hot.length + result.new_task.length + result.restart_required.length + result.skipped.length > 0) {
          setOutcome({ kind: action.kind, result, sent: sentKeys, at: Date.now() });
        }
        push("err", `${prefix}，草稿已保留`);
        return;
      }

      // 成功后重新 GET schema：reset 回落、环境变量覆盖、secret 的 configured 都以服务端为准。
      let fresh: SettingsSchema | null = null;
      try {
        fresh = await getSettingsSchema();
      } catch {
        fresh = null;
      }

      const sentSet = new Set(sentKeys);
      // 只把“本次提交过且被 skipped”的 key 视为未应用；后端 skipped 可能包含未变化的字段。
      const skippedSent = result.skipped.filter((k) => sentSet.has(k));
      const skippedSentSet = new Set(skippedSent);

      if (fresh) {
        const freshFields = fresh.groups.flatMap((g) => g.fields);
        const keep = new Set<string>();
        for (const f of freshFields) {
          // 未提交的字段（保存途中也没有输入被禁用，理论上不会有新草稿）以及被 skipped 的字段保留草稿。
          if (!sentSet.has(f.key) || skippedSentSet.has(f.key)) keep.add(f.key);
        }
        applySchema(fresh, keep);
      } else {
        // 兜底：保存成功但刷新失败时，用提交值在本地更新 baseline / draft，避免已保存的字段仍显示“未保存”。
        const known = schemaRef.current?.groups.flatMap((g) => g.fields) ?? [];
        const byKey = new Map(known.map((f) => [f.key, f] as const));
        const nextBaseline: Record<string, unknown> = { ...baseline };
        const nextDraft: DraftMap = { ...draftRef.current };
        if (action.kind === "save") {
          for (const [k, v] of Object.entries(action.values)) {
            const f = byKey.get(k);
            if (!f) continue;
            if (!f.secret) nextBaseline[k] = v;
            nextDraft[k] = f.secret ? "" : draftFromValue(f, v);
          }
        } else {
          for (const k of action.keys) {
            const f = byKey.get(k);
            if (!f) continue;
            nextDraft[k] = f.secret ? "" : draftFromValue(f, f.default);
            if (!f.secret) nextBaseline[k] = f.default;
          }
        }
        draftRef.current = nextDraft;
        setBaseline(nextBaseline);
        setDraft(nextDraft);
      }

      setFieldErrors({});
      setSaveError("");
      setOutcome({ kind: action.kind, result, sent: sentKeys, stale: fresh === null, at: Date.now() });
      if (isOast && sentKeys.length > 0 && skippedSent.length < sentKeys.length) {
        setOastNeedsRetest(true);
      }
      push("ok", summarizeSaveResult(result, sentKeys));
    } catch (e) {
      const err = toSettingsApiError(e);
      const { extra, knownCount } = applyFieldErrors(err.errors);
      const msg = extra.length > 0
        ? extra.join("；")
        : knownCount > 0
          ? `有 ${knownCount} 项字段校验未通过，请修正后再${action.kind === "reset" ? "重试" : "保存"}。`
          : (err.message || "请求失败");
      setSaveError(`${prefix}：${msg}`);
      setOutcome(null);
      push("err", `${prefix}${knownCount > 0 ? "：字段校验未通过" : ""}，草稿已保留`);
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const handleSaveClick = () => {
    if (savingRef.current) return;
    if (oastTestingRef.current) {
      push("info", "OAST 连接测试进行中，请稍候再保存");
      return;
    }
    setSaveError("");

    // 校验 + 转换：只处理 dirty 字段；数字空值 / 非法 / 越界在这里拦下。
    const errors: SettingsFieldError[] = [];
    const values: Record<string, unknown> = {};
    const confirmFields: SettingsField[] = [];
    for (const f of fields) {
      const dv = getDraftValue(f, draftRef.current);
      if (!isFieldDirty(f, baseline[f.key], dv)) continue;
      const coerced = coerceDraft(f, dv);
      if (!coerced.ok) {
        errors.push({ key: f.key, message: coerced.error || "无效的值" });
        continue;
      }
      values[f.key] = coerced.value;
      if (f.confirm) confirmFields.push(f);
    }

    if (errors.length > 0) {
      applyFieldErrors(errors);
      setSaveError(`有 ${errors.length} 项输入无效，请修正后再保存。`);
      push("err", "输入校验未通过，草稿已保留");
      return;
    }

    const keys = Object.keys(values);
    if (keys.length === 0) {
      push("info", "没有需要保存的修改");
      return;
    }

    if (confirmFields.length > 0) {
      // 危险字段（confirm=true）：保存前二次确认，并逐项列出 old → new。
      const changes: ChangeItem[] = confirmFields.map((f) => describeChange(f, baseline[f.key], values[f.key]));
      const otherCount = keys.length - confirmFields.length;
      setPendingAction({ kind: "save", values, keys });
      setConfirmData({
        title: "确认修改危险配置项",
        description: `以下 ${changes.length} 项被标记为变更需确认（confirm=true）。请确认 old → new 无误后再保存；本次保存共涉及 ${keys.length} 项。`,
        changes,
        note: `${otherCount > 0 ? `另有 ${otherCount} 项普通改动将一并保存。` : ""}保存成功后会按各字段的生效范围热加载 / 新任务生效 / 待重启，并写回 .env。`,
        confirmLabel: "确认保存",
        danger: true,
      });
      return;
    }

    void runSave({ kind: "save", values, keys });
  };

  const handleConfirm = () => {
    const action = pendingAction;
    if (!action || savingRef.current) return;
    setConfirmData(null);
    setPendingAction(null);
    void runSave(action);
  };

  const handleCancelConfirm = () => {
    if (savingRef.current) return;
    setConfirmData(null);
    setPendingAction(null);
  };

  const handleDiscard = () => {
    if (savingRef.current) return;
    // 回到服务端当前值（baseline），而不是重置成 code default。
    markDraft(draftFromBaseline(fields, baseline));
    setFieldErrors({});
    setSaveError("");
    setOutcome(null);
    setScrollTarget(null);
    push("info", "已放弃未保存的修改");
  };

  const requestResetGroup = (group: SettingsGroup) => {
    if (savingRef.current || group.fields.length === 0) return;
    if (oastTestingRef.current) {
      push("info", "OAST 连接测试进行中，请稍候再恢复默认");
      return;
    }
    const keys = group.fields.map((f) => f.key);
    const changes = group.fields.map((f) => describeReset(f, baseline[f.key]));
    const envCount = group.fields.filter((f) => f.source === "env").length;
    const dbCount = group.fields.filter((f) => f.source === "db").length;
    const draftInGroup = group.fields.filter(
      (f) => isFieldDirty(f, baseline[f.key], getDraftValue(f, draftRef.current)),
    ).length;

    const notes: string[] = [
      "reset 会删除 .env 中这些字段对应的 QS_* 配置行，并清除本进程热更新；值回落到代码默认 / 进程环境变量。此操作立即提交，不能通过“放弃修改”撤销。",
    ];
    if (envCount > 0) notes.push(`其中 ${envCount} 项当前来自环境变量：若由进程环境变量注入，reset 后仍以环境变量为准。`);
    if (dbCount > 0) notes.push(`其中 ${dbCount} 项当前来自数据库覆盖；reset 不会清除数据库覆盖，值可能保持不变。`);
    if (draftInGroup > 0) notes.push(`本组另有 ${draftInGroup} 项未保存的草稿修改，将随恢复默认一并丢弃。`);
    notes.push("其他分组的未保存草稿会保留。");

    setPendingAction({ kind: "reset", keys });
    setConfirmData({
      title: `恢复默认：${group.label}`,
      description: `将把本组 ${keys.length} 项提交 reset（下方逐项列出 当前值 → 默认值）。确认后立即请求后端，并以重新读取到的服务端生效值为准。`,
      changes,
      note: notes.join(" "),
      confirmLabel: `确认恢复默认（${keys.length} 项）`,
      danger: true,
    });
  };

  const requestResetField = (field: SettingsField) => {
    if (savingRef.current) return;
    if (oastTestingRef.current) {
      push("info", "OAST 连接测试进行中，请稍候再恢复默认");
      return;
    }
    setPendingAction({ kind: "reset", keys: [field.key] });
    setConfirmData({
      title: `恢复默认：${field.label}`,
      description: "将仅对这一项提交 reset；其他字段的未保存草稿会保留。",
      changes: [describeReset(field, baseline[field.key])],
      note: "reset 会删除 .env 中该项对应的 QS_* 配置行，并清除本进程热更新；若进程环境变量仍提供该值，reset 后仍保持已配置。数据库覆盖不会被 reset 清除。",
      confirmLabel: "确认恢复默认",
      danger: true,
    });
  };

  /** key → 人类可读 label（保存结果里可能出现 QS_* 环境变量名或跨 tab 的 key）。 */
  const labelFor = (key: string): string => {
    const direct = fieldByKey.get(key);
    if (direct) return direct.label;
    const guess = settingKeyFromEnvName(key);
    const viaEnv = fieldByKey.get(guess);
    if (viaEnv) return viaEnv.label;
    const all = schemaRef.current?.groups.flatMap((g) => g.fields) ?? [];
    const any = all.find((f) => f.key === key || f.key === guess);
    return any ? any.label : key;
  };

  // OAST 测试卡的 provider 提示：草稿 vs 当前生效。
  const providerField = fieldByKey.get("oast_provider");
  const draftProvider = providerField ? String(getDraftValue(providerField, draft)) : "";
  const savedProvider = providerField ? (() => {
    const v = baseline["oast_provider"];
    return v === null || v === undefined ? "" : String(v);
  })() : "";
  // 本次保存 / 恢复默认是否真的应用了至少一项（全部被 skipped 时不算“配置已变更”）。
  const outcomeApplied = outcome
    ? outcome.sent.some((k) => !outcome.result.skipped.includes(k))
    : false;
  // OAST 测试进行中也锁住保存 / 放弃 / 恢复默认，避免测试结果与已保存配置错位。
  const saveLocked = saving || oastTesting;

  /* ---------------------------- 加载 / 失败态 ---------------------------- */

  if (loading && !schema) {
    return (
      <Card>
        <div className="row" style={{ gap: 8, color: "var(--muted)", fontSize: 13 }}>
          <span style={{ display: "inline-flex", animation: "pulse 1.2s ease-in-out infinite" }}>
            <Icon name="refresh" size={14} />
          </span>
          正在读取配置 schema…
        </div>
      </Card>
    );
  }

  if (loadError || !schema) {
    return (
      <div className="stack">
        <Card title={`${TAB_TITLE[tab]} · 读取失败`}>
          <div className="banner" role="alert" style={{ marginBottom: 10 }}>
            <div style={{ minWidth: 0 }}>
              <div style={{ fontWeight: 600 }}>读取配置 schema 失败</div>
              <div style={{ fontSize: 12, marginTop: 4, wordBreak: "break-word" }}>
                {loadError || "后端未返回有效的 schema"}
              </div>
            </div>
          </div>
          <div className="hint" style={{ fontSize: 12, lineHeight: 1.7, marginBottom: 10 }}>
            本页依赖后端 <span className="mono">GET /api/settings/schema</span>。如果后端尚未升级到带 schema 的版本，
            请先部署后端；也可以点击“重试”。该失败不会影响其它标签页里的旧设置面板。
          </div>
          <button
            type="button"
            className="btn ghost"
            onClick={() => { void loadSchema("retry"); }}
            disabled={loading}
          >
            <Icon name="refresh" size={14} /> {loading ? "重试中…" : "重试"}
          </button>
        </Card>
        {isOast ? (
          <OastTestCard
            draftProvider=""
            savedProvider=""
            dirty={false}
            needsRetest={false}
            disabled={loading}
            onTested={() => setOastNeedsRetest(false)}
            onBusyChange={(busy) => { oastTestingRef.current = busy; setOastTesting(busy); }}
          />
        ) : null}
      </div>
    );
  }

  /* ------------------------------- 主渲染 ------------------------------- */

  const renderField = (f: SettingsField) => (
    <SettingsFieldRow
      key={f.key}
      field={f}
      value={getDraftValue(f, draft)}
      dirty={dirtyKeySet.has(f.key)}
      error={fieldErrors[f.key]}
      saving={saving}
      compact={!showAll}
      onChange={handleChange}
      onReset={requestResetField}
    />
  );

  return (
    <div className="stack">
      {groups.length === 0 ? (
        <Card>
          <Empty
            icon={isOast ? "server" : "settings"}
            title={isOast ? "暂无可配置的 OAST 字段" : "该标签页暂无可配置项"}
            hint={isOast
              ? "后端 schema 未返回 tab='oast' 的分组；仍可使用下方的“测试连接”检查已保存的 OAST 配置。若字段缺失，请确认后端已升级到包含 OAST 字段的版本。"
              : "后端 schema 未返回本标签页的分组；请确认后端已升级到包含设置 schema 的版本。"}
          />
        </Card>
      ) : null}

      {fields.length > 0 ? (
        <div className="row wrap" style={{ justifyContent: "space-between", gap: 8, alignItems: "center", marginBottom: 2 }}>
          <span className="muted" style={{ fontSize: 12, lineHeight: 1.6 }}>
            {showAll
              ? `显示全部配置（${fields.length} 项，其中高级 ${advancedCount} 项）`
              : `只显示常用项 ${basicCount} 个`}
            {!showAll && advancedCount > 0 ? " · 高级项保持默认即可，需要时再展开" : ""}
          </span>
          {advancedCount > 0 ? (
            <button
              type="button"
              className="btn ghost"
              onClick={() => setShowAll((v) => !v)}
              aria-expanded={showAll}
              style={{ fontSize: 12, padding: "5px 9px" }}
            >
              {showAll ? "只看常用项" : `显示全部配置（+${advancedCount}）`}
            </button>
          ) : null}
        </div>
      ) : null}

      {visibleGroups.map((group) => {
        const groupDirty = group.fields.filter((f) => dirtyKeySet.has(f.key)).length;
        const groupError = group.fields.filter((f) => fieldErrors[f.key]).length;

        return (
          <Card
            key={group.id}
            title={(
              <span className="row wrap" style={{ gap: 7, alignItems: "center" }}>
                <span>{group.label}</span>
                {groupDirty > 0 ? <span className="chip chip-warn">已修改 {groupDirty} 项</span> : null}
                {groupError > 0 ? <span className="chip chip-bad">有 {groupError} 项校验错误</span> : null}
              </span>
            )}
            extra={(
              <button
                type="button"
                className="btn ghost"
                disabled={saving || oastTesting || group.fields.length === 0}
                onClick={() => requestResetGroup(showAll
                  ? group
                  : { ...group, fields: group.fields.filter((f) => !f.advanced) })}
                title="按组恢复默认：提交 reset（会删除 .env 中对应行），保存前会二次确认并列出 old → new"
              >
                <Icon name="refresh" size={13} /> 恢复默认
              </button>
            )}
          >
            {showAll && group.description ? (
              <div className="muted" style={{ fontSize: 12, lineHeight: 1.7, marginBottom: 6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                {group.description}
              </div>
            ) : null}

            {group.fields.length === 0 ? (
              <div className="muted" style={{ fontSize: 12 }}>该分组暂无字段。</div>
            ) : null}

            {group.fields.map((f) => renderField(f))}
          </Card>
        );
      })}

      {isOast ? (
        <OastTestCard
          draftProvider={draftProvider}
          savedProvider={savedProvider}
          dirty={hasDirty}
          needsRetest={oastNeedsRetest}
          disabled={saving}
          onTested={() => setOastNeedsRetest(false)}
          onBusyChange={(busy) => { oastTestingRef.current = busy; setOastTesting(busy); }}
        />
      ) : null}

      {fields.length > 0 ? (
        <div style={{ position: "sticky", bottom: 10, zIndex: 20 }}>
          <div className="card" style={{ padding: "12px 14px", boxShadow: "0 12px 30px -18px rgba(15, 35, 60, .55)" }}>
            {saveError ? (
              <div className="banner" role="alert" style={{ marginBottom: 10, alignItems: "flex-start" }}>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 600, wordBreak: "break-word" }}>{saveError}</div>
                  <div style={{ fontSize: 11.5, marginTop: 3, color: "var(--bad)", opacity: 0.9 }}>
                    草稿已保留，未保存的值不会丢失；修正后请重新保存。
                  </div>
                </div>
              </div>
            ) : null}

            {outcome ? <SaveOutcomeView outcome={outcome} labelFor={labelFor} /> : null}

            {isOast && outcome && outcomeApplied && oastNeedsRetest ? (
              <div className="hint" style={{ fontSize: 11.5, marginBottom: 8, lineHeight: 1.65 }}>
                OAST 配置已变更：请重新点击“测试连接”，确认新配置可用（旧的测试结论可能已过期）。
              </div>
            ) : null}

            <div className="row wrap" style={{ justifyContent: "space-between", gap: 10 }}>
              <div className="row wrap" style={{ gap: "4px 8px", minWidth: 0, alignItems: "center" }}>
                <span style={{
                  width: 7, height: 7, borderRadius: "50%", flex: "0 0 auto",
                  background: saveLocked ? "var(--accent)" : hasDirty ? "var(--warn)" : "var(--ok)",
                }} />
                <span style={{
                  fontSize: 12.5, fontWeight: 550,
                  color: hasDirty && !saveLocked ? "var(--text)" : "var(--muted)",
                }}>
                  {saving
                    ? "正在保存…"
                    : oastTesting
                      ? "OAST 连接测试进行中…"
                      : hasDirty
                        ? `有 ${dirtyCount} 项未保存修改${!showAll && hiddenDirty > 0 ? `（含 ${hiddenDirty} 项高级）` : ""}`
                        : "当前修改已全部保存"}
                </span>
                {!saving && hasDirty ? (
                  <span className="muted" style={{ fontSize: 11.5 }}>
                    · 只提交有变化的字段；保存后按生效范围热加载并写回 .env
                  </span>
                ) : null}
                {!saving && Object.keys(fieldErrors).length > 0 ? (
                  <span style={{ fontSize: 11.5, color: "var(--bad)" }}>
                    · 有 {Object.keys(fieldErrors).length} 项校验未通过
                  </span>
                ) : null}
              </div>

              <div className="row" style={{ gap: 8 }}>
                <button
                  type="button"
                  className="ghost"
                  onClick={handleDiscard}
                  disabled={!hasDirty || saveLocked}
                  title="丢弃当前标签页未保存的草稿，回到服务端当前值"
                >
                  放弃修改
                </button>
                <button
                  type="button"
                  className="primary"
                  onClick={handleSaveClick}
                  disabled={!hasDirty || saveLocked}
                  title={oastTesting
                    ? "OAST 连接测试进行中，请稍候再保存"
                    : hasDirty ? "只提交有变化的字段；confirm=true 的字段会先二次确认" : "没有需要保存的修改"}
                >
                  <Icon name="check" size={14} /> {saving ? "保存中…" : `保存全部${dirtyCount > 0 ? `（${dirtyCount}）` : ""}`}
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : null}

      <SettingsConfirmDialog
        data={confirmData}
        busy={saving}
        onCancel={handleCancelConfirm}
        onConfirm={handleConfirm}
      />
    </div>
  );
}
