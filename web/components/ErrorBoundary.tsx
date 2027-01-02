"use client";

import { Component, type ReactNode } from "react";

/**
 * 兜底错误边界：一个组件抛错不该让整页白屏。
 * 今天真实发生过一次：列表里 `t.goal.slice()` 因字段缺失抛错，整页直接 "Application error"。
 */
export default class ErrorBoundary extends Component<
  { children: ReactNode; title?: string },
  { err: Error | null }
> {
  state = { err: null as Error | null };

  static getDerivedStateFromError(err: Error) {
    return { err };
  }

  componentDidCatch(err: Error) {
    // 留一条可查的痕迹，但不打断用户
    console.error("[qsight] 组件崩溃：", err);
  }

  render() {
    if (!this.state.err) return this.props.children;
    return (
      <div className="card u-padding-20px" >
        <div className="fw-600 u-margin-bottom-8px" >
          {this.props.title || "这一块加载失败"}
        </div>
        <div className="muted text-base u-margin-bottom-12px" >
          {String(this.state.err?.message || this.state.err)}
        </div>
        <button
          className="ghost"
          onClick={() => this.setState({ err: null })}
        >
          重试这一块
        </button>
      </div>
    );
  }
}
