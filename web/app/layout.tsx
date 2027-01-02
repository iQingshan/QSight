import type { Metadata } from "next";
import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/shell.css";
import "./styles/primitives.css";
import "./styles/features.css";
import "./styles/responsive.css";
import "./styles/keyframes.css";
import "./styles/utilities.css";
import "./styles/generated-utilities.css";
import Shell from "@/components/Shell";
import ErrorBoundary from "@/components/ErrorBoundary";

export const metadata: Metadata = {
  title: "QSight · 自主安全测试平台",
  description: "LangGraph 驱动的自主安全测试平台：任务图、沙箱执行、可观测与能力洞察。",
  manifest: "/site.webmanifest",
  icons: {
    icon: [
      { url: "/icon.svg", type: "image/svg+xml" },
      { url: "/favicon.ico", sizes: "any" },
      { url: "/icon-192.png", type: "image/png", sizes: "192x192" },
      { url: "/icon-512.png", type: "image/png", sizes: "512x512" },
    ],
    shortcut: "/favicon.ico",
    apple: "/apple-touch-icon.png",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="zh-CN" data-theme="light" suppressHydrationWarning>
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `try{var t=localStorage.getItem('qsight.theme')||'light';document.documentElement.dataset.theme=t;}catch(e){}`,
          }}
        />
      </head>
      <body>
        <ErrorBoundary title="页面加载失败">
          <Shell>{children}</Shell>
        </ErrorBoundary>
      </body>
    </html>
  );
}
