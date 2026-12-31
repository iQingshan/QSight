"use client";
/**
 * 草稿保留（localStorage，按逻辑 key 隔离）+ 少量纯函数，便于在页面 / Sidecar 复用。
 * key 示例：`chat:<sid>`、`chat:new:<taskId>`、`sidecar:<findingId>:<sid|new>`。
 */
import { useCallback, useEffect, useRef, useState } from "react";

const PREFIX = "qsight.chat.draft.v1.";

export function draftStorageKey(key: string): string {
  return PREFIX + key;
}

export function readDraftValue(key: string): string | null {
  try {
    if (typeof window === "undefined") return null;
    return window.localStorage.getItem(draftStorageKey(key));
  } catch {
    return null;
  }
}

export function writeDraftValue(key: string, value: string): void {
  try {
    if (typeof window === "undefined") return;
    const k = draftStorageKey(key);
    if (value) window.localStorage.setItem(k, value);
    else window.localStorage.removeItem(k);
  } catch {
    /* 隐私模式 / quota 超限：忽略，不影响发送 */
  }
}

/**
 * 把 fromKey 的草稿迁移到 toKey（新会话创建后保留用户已输入的内容）；返回迁移的文本。
 */
export function moveDraftValue(fromKey: string, toKey: string): string {
  if (!fromKey || !toKey || fromKey === toKey) return "";
  const v = readDraftValue(fromKey);
  if (!v || !v.trim()) {
    if (v !== null) writeDraftValue(fromKey, "");
    return "";
  }
  writeDraftValue(toKey, v);
  writeDraftValue(fromKey, "");
  return v;
}

export interface DraftController {
  /** 受控 textarea 的 value（key 切换后立即返回新 key 的草稿）。 */
  value: string;
  /** 更新草稿并持久化到 localStorage。 */
  setValue: (next: string) => void;
  /** 清空当前草稿。 */
  clear: () => void;
  /** 当前逻辑 key。 */
  key: string;
}

export function useDraft(key: string, initial = ""): DraftController {
  const [state, setState] = useState<{ key: string; value: string }>({ key, value: initial });
  // 始终指向最新 key，避免异步恢复草稿时写到上一个会话。
  const keyRef = useRef(key);
  keyRef.current = key;

  useEffect(() => {
    // 只在客户端读 localStorage，避免 SSR / 水合不一致。
    const saved = readDraftValue(key);
    setState({ key, value: saved ?? initial });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const setValue = useCallback((next: string) => {
    const k = keyRef.current;
    setState({ key: k, value: next });
    writeDraftValue(k, next);
  }, []);

  const clear = useCallback(() => {
    setValue("");
  }, [setValue]);

  // key 刚切换、effect 尚未跑完的那一帧：直接读新 key 的持久化草稿。
  const value = state.key === key ? state.value : (readDraftValue(key) ?? initial);
  return { value, setValue, clear, key };
}
