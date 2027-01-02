"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Icon, ToastProvider } from "@/components/ui";

/** 菜单按职能分组；每组标签统一 4 字宽，视觉上等长对齐 */
const NAV_GROUPS: { group: string; items: { href: string; icon: string; label: string }[] }[] = [
  {
    group: "作战",
    items: [
      { href: "/", icon: "dashboard", label: "总览" },
      { href: "/tasks", icon: "tasks", label: "任务" },
      { href: "/chat", icon: "chat", label: "对话" },
      { href: "/scheduler", icon: "clock", label: "调度" },
    ],
  },
  {
    group: "能力",
    items: [
      { href: "/traffic", icon: "activity", label: "流量" },
      { href: "/replayer", icon: "arrow", label: "重放" },
      { href: "/skills", icon: "file", label: "技能" },
      { href: "/mcp", icon: "server", label: "MCP" },
    ],
  },
  {
    group: "观测",
    items: [
      { href: "/vulns", icon: "bug", label: "漏洞" },
      { href: "/llm", icon: "bolt", label: "模型" },
      { href: "/logs", icon: "search", label: "日志" },
      { href: "/approvals", icon: "approvals", label: "审批" },
    ],
  },
  {
    group: "配置",
    items: [
      { href: "/agents", icon: "target", label: "角色" },
      { href: "/rag", icon: "graph", label: "知识" },
      { href: "/archives", icon: "folder", label: "归档" },
      { href: "/settings", icon: "settings", label: "设置" },
    ],
  },
];

const NAV = NAV_GROUPS.flatMap((g) => g.items);
const PAGE_TITLE: Record<string, string> = {
  "/": "总览", "/tasks": "任务", "/task": "任务详情", "/chat": "对话",
  "/scheduler": "调度", "/traffic": "流量", "/replayer": "重放", "/skills": "技能",
  "/mcp": "MCP", "/llm": "模型", "/logs": "日志",
  "/approvals": "审批", "/vulns": "漏洞",
  "/agents": "角色", "/rag": "知识", "/archives": "归档", "/settings": "设置",
  "/ops": "运维",
};

export default function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [pending, setPending] = useState(0);
  const [health, setHealth] = useState(true);
  const [navOpen, setNavOpen] = useState(false);
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [me, setMe] = useState<{ sub: string } | null>(null);
  const [requireLogin, setRequireLogin] = useState(false);

  useEffect(() => {
    const saved = (localStorage.getItem("qsight.theme") as "light" | "dark") || "light";
    setTheme(saved);
    document.documentElement.dataset.theme = saved;
  }, []);

  const toggleTheme = () => {
    const next = theme === "light" ? "dark" : "light";
    setTheme(next);
    document.documentElement.dataset.theme = next;
    localStorage.setItem("qsight.theme", next);
  };

  useEffect(() => {
    api.me?.().then((r: any) => setMe(r)).catch(() => setMe(null));
    api.authStatus?.().then((r: any) => setRequireLogin(!!r?.require_login)).catch(() => {});
  }, []);

  const load = () => {
    api.approvals("pending").then((r) => setPending(r.items.length)).catch(() => setPending(0));
    fetch("/api/health").then((r) => setHealth(r.ok)).catch(() => setHealth(false));
  };
  useEffect(load, []);
  useEffect(() => {
    let timer: number | undefined;
    const es = new EventSource("/api/stream");
    es.onopen = () => setHealth(true);
    es.onerror = () => setHealth(false);
    es.onmessage = () => {
      if (timer) return;
      timer = window.setTimeout(() => {
        timer = undefined;
        load();
      }, 1500);
    };
    return () => {
      if (timer) window.clearTimeout(timer);
      es.close();
    };
  }, []);

  // trailingSlash 下 usePathname 会返回 "/chat/"，统一去掉尾斜杠再比对
  const path = (pathname || "/").replace(/\/+$/, "") || "/";
  const active = path.startsWith("/tasks") || path.startsWith("/task") ? "/tasks" : path;
  // `/tasks` 是列表（标题“任务”），只有 `/task` 才是任务详情。
  const pageTitle = path === "/task" || path.startsWith("/task/")
    ? "任务详情" : (PAGE_TITLE[active] || "工作台");
  const isChat = path === "/chat";

  useEffect(() => { setNavOpen(false); }, [pathname]);

  return (
    <ToastProvider>
      <div className="layout">
        <aside className={`sidebar ${navOpen ? "open" : ""}`}>
          <div className="brand u-cursor-pointer" onClick={() => router.push("/")} >
            <div className="brand-mark"><Icon name="shield" size={19} /></div>
            <div>
              <div className="brand-text">Q<em>Sight</em></div>
              <div className="brand-sub">autonomous security</div>
            </div>
          </div>

          <nav className="sidebar-nav" aria-label="主导航">
            {NAV_GROUPS.map((g) => (
              <div key={g.group} className="nav-group">
                <div className="nav-group-title">{g.group}</div>
                {g.items.map((n) => (
                  <Link key={n.href} href={n.href}
                        aria-current={active === n.href ? "page" : undefined}
                        className={`nav-item ${active === n.href ? "active" : ""}`}>
                    <Icon name={n.icon} size={16} />
                    <span className="nav-label">{n.label}</span>
                    {n.href === "/approvals" && pending > 0 && <span className="nav-badge">{pending}</span>}
                  </Link>
                ))}
              </div>
            ))}
          </nav>

          <div className="sidebar-foot">
            <div className="account" title={me ? `登录身份：${me.sub}` : "未登录 · 本地模式"}>
              <div className="account-avatar">{(me?.sub || "?").slice(0, 1).toUpperCase()}</div>
              <div className="account-main">
                <div className="account-name">{me?.sub && me.sub !== "anonymous" ? me.sub : "未登录"}</div>
                <div className="account-sub">
                  <span className="account-dot" data-on={String(!!me && me.sub !== "anonymous")} />
                  {me?.sub && me.sub !== "anonymous" ? "已登录" : (requireLogin ? "需要登录" : "本地模式")}
                </div>
              </div>
              <button type="button" className="ghost icon" title="账号设置"
                      onClick={() => router.push("/settings")}>
                <Icon name="settings" size={14} />
              </button>
            </div>
            <button className="ghost justify-start" onClick={toggleTheme} >
              <Icon name={theme === "light" ? "moon" : "sun"} size={15} />
              {theme === "light" ? "切换深色" : "切换浅色"}
            </button>
            <div className="agent-card">
              <div className="row">
                <span className="live" style={{ background: health ? undefined : "var(--bad)" }} />
                <span className="text-default" >{health ? "引擎在线" : "引擎离线"}</span>
              </div>
              <div className="row u-margin-top-6px u-gap-6px" >
                <Icon name="lock" size={13} />
                <span>范围保护 · 已开启</span>
              </div>
              <div className="row u-margin-top-6px u-gap-6px" >
                <Icon name="bolt" size={13} />
                <span>沙箱执行 · 已启用</span>
              </div>
            </div>
            <div className="muted text-xs u-padding-0-4px" >v0.3 · Next.js / LangGraph</div>
          </div>
        </aside>

        <main className={`main ${isChat ? "main-chat" : ""}`}>
          <header className="topbar">
            <div className="topbar-left">
              <button type="button" className="nav-toggle" onClick={() => setNavOpen((v) => !v)}
                      aria-label="打开导航" title="导航">
                <Icon name="menu" size={17} />
              </button>
              <span className="topbar-brand">QSight</span>
              <span className="topbar-sep">/</span>
              <strong>{pageTitle}</strong>
            </div>
            <div className="topbar-right">
              <span className="topbar-tag"><Icon name="shield" size={13} /> 范围隔离</span>
              <span className={`topbar-health ${health ? "ok" : "down"}`}>
                <i /> {health ? "引擎在线" : "引擎离线"}
              </span>
            </div>
          </header>
          <div className="main-content">{children}</div>
        </main>
        {navOpen ? <div className="sidebar-mask" onClick={() => setNavOpen(false)} /> : null}
      </div>
    </ToastProvider>
  );
}
