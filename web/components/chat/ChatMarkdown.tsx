"use client";
/**
 * ChatMarkdown：把 chat-md 解析出的 AST 渲染为 React 元素。
 * - 不注入 HTML（React 文本节点自动转义），原始 HTML 只显示为文字；
 * - 不加载外部图片（无 <img>）；
 * - 外链一律 target=_blank + rel="noopener noreferrer"；
 * - 围栏代码块带复制按钮；未闭合围栏同样按代码块渲染（流式输出友好）。
 */
import { createElement, useCallback, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { Icon } from "@/components/ui";
import { parseMarkdown, type MdBlock, type MdInline } from "@/lib/chat-md";

export interface ChatMarkdownProps {
  content: string;
  className?: string;
  style?: CSSProperties;
}

const INLINE_CODE_STYLE: CSSProperties = {
  fontFamily: "var(--mono)",
  fontSize: "0.92em",
  padding: "1px 5px",
  borderRadius: 5,
  background: "var(--surface-3)",
  border: "1px solid var(--line)",
  color: "var(--text)",
  whiteSpace: "pre-wrap",
  overflowWrap: "anywhere",
};

const LINK_STYLE: CSSProperties = {
  color: "var(--accent)",
  textDecoration: "underline",
  textUnderlineOffset: 2,
  overflowWrap: "anywhere",
};

const LIST_STYLE: CSSProperties = { margin: 0, paddingLeft: 21, display: "grid", gap: 3, minWidth: 0 };

const HEADING_SIZE: Record<number, string> = {
  1: "1.28em",
  2: "1.16em",
  3: "1.06em",
  4: "1em",
  5: "0.96em",
  6: "0.92em",
};

function InlineCode({ value }: { value: string }) {
  return <code style={INLINE_CODE_STYLE}>{value}</code>;
}

function CodeBlock({ lang, value }: { lang: string; value: string }) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const copy = useCallback(async () => {
    setFailed(false);
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      } else if (typeof document !== "undefined") {
        // 旧浏览器 / 非安全上下文的兜底。
        const ta = document.createElement("textarea");
        ta.value = value;
        ta.setAttribute("readonly", "true");
        ta.style.position = "fixed";
        ta.style.top = "-1000px";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(ta);
        if (!ok) throw new Error("copy failed");
      } else {
        throw new Error("clipboard unavailable");
      }
      setCopied(true);
      if (timerRef.current) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => setCopied(false), 1500);
    } catch {
      setFailed(true);
      setCopied(false);
    }
  }, [value]);

  return (
    <div className="code-wrap" style={{ minWidth: 0 }}>
      <button
        type="button"
        className="code-copy"
        onClick={copy}
        title="复制代码"
        aria-label="复制代码"
        style={{ top: 7, right: 7 }}
      >
        <Icon name={copied ? "check" : "file"} size={12} /> {copied ? "已复制" : failed ? "复制失败" : "复制"}
      </button>
      <pre
        className="code-block scroll-y"
        style={{ maxHeight: 360, paddingTop: 32, whiteSpace: "pre", overflowX: "auto", margin: 0 }}
        data-lang={lang || undefined}
      >
        <code style={{ fontFamily: "var(--mono)", fontSize: "inherit" }}>{value}</code>
      </pre>
    </div>
  );
}

function renderInline(nodes: MdInline[], keyPrefix: string): ReactNode[] {
  return nodes.map((node, i) => {
    const key = `${keyPrefix}-${i}`;
    switch (node.type) {
      case "text":
        return node.value;
      case "strong":
        return (
          <strong key={key} style={{ fontWeight: 700 }}>
            {renderInline(node.children, key)}
          </strong>
        );
      case "em":
        return (
          <em key={key} style={{ fontStyle: "italic" }}>
            {renderInline(node.children, key)}
          </em>
        );
      case "code":
        return <InlineCode key={key} value={node.value} />;
      case "link":
        return (
          <a key={key} href={node.href} target="_blank" rel="noopener noreferrer" style={LINK_STYLE} title={node.href}>
            {renderInline(node.children, key)}
          </a>
        );
      case "br":
        return <br key={key} />;
      default:
        return null;
    }
  });
}

function renderBlocks(blocks: MdBlock[], keyPrefix: string): ReactNode[] {
  return blocks.map((block, i) => {
    const key = `${keyPrefix}-${i}`;
    switch (block.type) {
      case "paragraph":
        return (
          <p key={key} style={{ margin: 0, overflowWrap: "anywhere" }}>
            {renderInline(block.children, key)}
          </p>
        );
      case "heading": {
        const level = Math.min(6, Math.max(1, block.level || 1));
        return createElement(
          `h${level}`,
          {
            key,
            style: {
              margin: "2px 0 0",
              fontSize: HEADING_SIZE[level] || "1em",
              fontWeight: 680,
              lineHeight: 1.4,
              color: "var(--text)",
            },
          },
          renderInline(block.children, key),
        );
      }
      case "code":
        return <CodeBlock key={key} lang={block.lang} value={block.value} />;
      case "list": {
        const tag = block.ordered ? "ol" : "ul";
        const props: Record<string, unknown> = { key, style: LIST_STYLE };
        if (block.ordered && block.start !== 1) props.start = block.start;
        return createElement(
          tag,
          props,
          block.items.map((item, j) => {
            const itemKey = `${key}-i${j}`;
            return (
              <li key={itemKey} style={{ margin: 0, minWidth: 0, overflowWrap: "anywhere" }}>
                {renderInline(item.children, itemKey)}
                {item.sub.length > 0 ? (
                  <div style={{ display: "grid", gap: 5, marginTop: 4, minWidth: 0 }}>{renderBlocks(item.sub, `${itemKey}-s`)}</div>
                ) : null}
              </li>
            );
          }),
        );
      }
      case "blockquote":
        return (
          <blockquote
            key={key}
            style={{
              margin: 0,
              padding: "2px 0 2px 10px",
              borderLeft: "3px solid var(--line-strong)",
              color: "var(--text-2)",
              display: "grid",
              gap: 5,
              minWidth: 0,
            }}
          >
            {renderBlocks(block.children, `${key}-q`)}
          </blockquote>
        );
      case "hr":
        return <hr key={key} style={{ border: "none", borderTop: "1px solid var(--line)", margin: "6px 0", width: "100%" }} />;
      default:
        return null;
    }
  });
}

export default function ChatMarkdown({ content, className = "", style }: ChatMarkdownProps) {
  const blocks = useMemo(() => parseMarkdown(content || ""), [content]);
  return (
    <div
      className={className}
      data-chat-markdown="1"
      style={{ display: "flex", flexDirection: "column", gap: 8, minWidth: 0, overflowWrap: "anywhere", ...style }}
    >
      {renderBlocks(blocks, "b")}
    </div>
  );
}
