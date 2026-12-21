"use client";

import { useEffect, useRef } from "react";

/** 全局活动 SSE（/api/stream）→ 防抖回调；替代页面级 setInterval 轮询。 */
export function useGlobalActivity(onActivity: () => void, debounceMs = 1500, enabled = true) {
  const ref = useRef(onActivity);
  ref.current = onActivity;
  useEffect(() => {
    if (!enabled) return;
    let timer: number | undefined;
    const es = new EventSource("/api/stream");
    const fire = () => {
      if (timer) return;
      timer = window.setTimeout(() => {
        timer = undefined;
        ref.current();
      }, debounceMs);
    };
    // backend emits named `activity` SSE events; onmessage only sees unnamed events
    es.addEventListener("activity", fire);
    es.onmessage = fire;
    // SSE can be delayed/reconnected by a proxy; a light visible-tab fallback
    const poll = window.setInterval(() => {
      if (document.visibilityState === "visible") fire();
    }, 5000);
    const onVisible = () => {
      if (document.visibilityState === "visible") ref.current();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      if (timer) window.clearTimeout(timer);
      window.clearInterval(poll);
      document.removeEventListener("visibilitychange", onVisible);
      es.close();
    };
  }, [debounceMs, enabled]);
}
