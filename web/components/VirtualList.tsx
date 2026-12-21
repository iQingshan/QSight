"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";

/** 固定行高的轻量虚拟列表（无第三方依赖）。 */
export default function VirtualList<T>({ items, rowHeight = 38, height = 520, overscan = 6,
  render, className = "" }: {
  items: T[];
  rowHeight?: number;
  height?: number;
  overscan?: number;
  render: (item: T, index: number) => ReactNode;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const total = items.length * rowHeight;
  const start = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const end = Math.min(items.length, Math.ceil((scrollTop + height) / rowHeight) + overscan);

  useEffect(() => { setScrollTop(0); if (ref.current) ref.current.scrollTop = 0; }, [items.length]);

  return (
    <div ref={ref} className={`vlist ${className}`} style={{ height, overflowY: "auto" }}
         onScroll={(e) => setScrollTop((e.target as HTMLDivElement).scrollTop)}>
      <div style={{ height: total, position: "relative" }}>
        {items.slice(start, end).map((item, j) => (
          <div key={start + j} style={{ position: "absolute", top: (start + j) * rowHeight,
            left: 0, right: 0, height: rowHeight }}>
            {render(item, start + j)}
          </div>
        ))}
      </div>
    </div>
  );
}
