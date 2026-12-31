/**
 * 零依赖、安全的 Markdown 子集解析器（Chat v2）。
 *
 * 支持：段落、ATX 标题、无序/有序列表（含简单嵌套）、引用块、分隔线、
 * 粗体/斜体、行内代码、围栏代码块（``` / ~~~，未闭合按代码处理）、
 * http(s) 链接。原始 HTML 一律按文本输出；图片语法不加载外部图片
 * （`![alt](url)` 至多退化为 "!" + 链接文本）；链接只允许 http(s) 且
 * 由渲染层附加 rel="noopener noreferrer"。
 *
 * 输出 AST（parseMarkdown）供 React 渲染；也提供转义后的 HTML（renderMarkdown）
 * 便于测试/非 React 场景。两者都不会产生未转义的用户输入。
 */

export type MdInline =
  | { type: "text"; value: string }
  | { type: "strong"; children: MdInline[] }
  | { type: "em"; children: MdInline[] }
  | { type: "code"; value: string }
  | { type: "link"; href: string; children: MdInline[] }
  | { type: "br" };

export interface MdListItem {
  /** 条目首段的行内内容。 */
  children: MdInline[];
  /** 条目内除首段外的其余块（嵌套列表、后续段落、代码块等）。 */
  sub: MdBlock[];
}

export type MdBlock =
  | { type: "paragraph"; children: MdInline[] }
  | { type: "heading"; level: number; children: MdInline[] }
  | { type: "code"; lang: string; value: string; closed: boolean }
  | { type: "list"; ordered: boolean; start: number; items: MdListItem[] }
  | { type: "blockquote"; children: MdBlock[] }
  | { type: "hr" };

const MAX_DEPTH = 8;
const MAX_INLINE_DEPTH = 10;

/* ------------------------------------------------------------------ */
/* 预处理                                                              */
/* ------------------------------------------------------------------ */

function expandLeadingTabs(line: string): string {
  if (!line.includes("\t")) return line;
  let out = "";
  let i = 0;
  let col = 0;
  while (i < line.length) {
    const ch = line[i];
    if (ch === " ") {
      out += " ";
      col += 1;
      i += 1;
    } else if (ch === "\t") {
      const add = 4 - (col % 4);
      out += " ".repeat(add);
      col += add;
      i += 1;
    } else {
      break;
    }
  }
  return out + line.slice(i);
}

function toLines(src: string): string[] {
  return String(src ?? "")
    .replace(/\r\n?/g, "\n")
    .replace(/^\uFEFF/, "")
    .split("\n")
    .map(expandLeadingTabs);
}

function indentWidth(line: string): number {
  let n = 0;
  while (line[n] === " ") n += 1;
  return n;
}

/* ------------------------------------------------------------------ */
/* 块级识别                                                            */
/* ------------------------------------------------------------------ */

interface FenceInfo {
  char: "`" | "~";
  len: number;
  lang: string;
}

function matchFenceOpen(line: string): FenceInfo | null {
  const m = /^[ \t]*(`{3,}|~{3,})(.*)$/.exec(line);
  if (!m) return null;
  const marker = m[1];
  const rest = m[2];
  // 反引号围栏的 info 不能含反引号，否则视为行内代码。
  if (marker[0] === "`" && rest.includes("`")) return null;
  const lang = (rest.trim().split(/\s+/)[0] || "").replace(/[^\w+#.-]/g, "").slice(0, 24);
  return { char: marker[0] === "~" ? "~" : "`", len: marker.length, lang };
}

function isFenceClose(line: string, info: FenceInfo): boolean {
  const m = /^[ \t]*(`{3,}|~{3,})[ \t]*$/.exec(line);
  return !!m && m[1][0] === info.char && m[1].length >= info.len;
}

function matchHeading(line: string): { level: number; text: string } | null {
  const m = /^ {0,3}(#{1,6})(?:[ \t]+(.*))?$/.exec(line);
  if (!m) return null;
  const level = m[1].length;
  let text = m[2] ?? "";
  // 去掉可选的收尾 #（CommonMark：前面需有空白）。
  text = text.replace(/[ \t]+#+[ \t]*$/, "").trim();
  return { level, text };
}

function isHr(line: string): boolean {
  return /^ {0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$/.test(line);
}

interface ListMarker {
  indent: number;
  ordered: boolean;
  /** 列表符号：无序为 - / + / *，有序为 . / )。符号变化即开始新列表（CommonMark 行为）。 */
  delim: string;
  start: number;
  rest: string;
}

function matchListMarker(line: string): ListMarker | null {
  // 允许任意前导空格（缩进代码块不在本子集内；列表项内递归时会先做 dedent）。
  const m = /^( *)([-+*]|\d{1,9}[.)])(?:([ \t]+)(.*))?$/.exec(line);
  if (!m) return null;
  const marker = m[2];
  const ordered = /\d/.test(marker[0]);
  return {
    indent: m[1].length,
    ordered,
    delim: ordered ? marker[marker.length - 1] : marker,
    start: ordered ? parseInt(marker, 10) : 1,
    rest: m[4] ?? "",
  };
}

function isBlockStart(line: string): boolean {
  return (
    !!matchFenceOpen(line) ||
    !!matchHeading(line) ||
    isHr(line) ||
    /^ {0,3}>/.test(line) ||
    !!matchListMarker(line)
  );
}

/* ------------------------------------------------------------------ */
/* 列表                                                                */
/* ------------------------------------------------------------------ */

function parseList(lines: string[], start: number, depth: number): { block: MdBlock; next: number } {
  const first = matchListMarker(lines[start]);
  if (!first) {
    const raw = lines[start] ?? "";
    return { block: { type: "paragraph", children: parseInline(raw) }, next: start + 1 };
  }
  const ordered = first.ordered;
  const delim = first.delim;
  const baseIndent = first.indent;
  const items: MdListItem[] = [];
  let i = start;
  let guard = 0;

  while (i < lines.length && guard++ < 20000) {
    // 列表项之间的空行：若后面还是同级同类 marker，则继续同一列表。
    if (!lines[i].trim()) {
      let j = i;
      while (j < lines.length && !lines[j].trim()) j += 1;
      const nm = j < lines.length ? matchListMarker(lines[j]) : null;
      if (nm && nm.indent === baseIndent && nm.ordered === ordered && nm.delim === delim) {
        i = j;
      } else {
        break;
      }
    }
    const marker = matchListMarker(lines[i]);
    if (!marker || marker.indent !== baseIndent || marker.ordered !== ordered || marker.delim !== delim) break;

    const itemLines: string[] = [marker.rest];
    i += 1;
    // 收集属于该条目的续行：缩进更深的行（含空行后的缩进行）都算。
    while (i < lines.length) {
      const l = lines[i];
      if (!l.trim()) {
        let j = i + 1;
        while (j < lines.length && !lines[j].trim()) j += 1;
        if (j < lines.length && indentWidth(lines[j]) > baseIndent) {
          itemLines.push("");
          i = j;
          continue;
        }
        break;
      }
      const ind = indentWidth(l);
      if (ind > baseIndent) {
        const strip = Math.min(ind, baseIndent + 2);
        itemLines.push(l.slice(strip));
        i += 1;
        continue;
      }
      break;
    }

    let blocks: MdBlock[];
    if (depth >= MAX_DEPTH) {
      const text = itemLines.join("\n").trim();
      blocks = text ? [{ type: "paragraph", children: parseInline(text) }] : [];
    } else {
      blocks = parseBlocks(itemLines, depth + 1);
    }
    let children: MdInline[] = [];
    let sub: MdBlock[] = [];
    if (blocks.length && blocks[0].type === "paragraph") {
      children = blocks[0].children;
      sub = blocks.slice(1);
    } else if (blocks.length) {
      sub = blocks;
    }
    items.push({ children, sub });
  }

  return { block: { type: "list", ordered, start: first.start, items }, next: i };
}

/* ------------------------------------------------------------------ */
/* 块级解析                                                            */
/* ------------------------------------------------------------------ */

function parseBlocks(lines: string[], depth: number): MdBlock[] {
  const blocks: MdBlock[] = [];
  let i = 0;
  if (depth > MAX_DEPTH) {
    const text = lines.join("\n").trim();
    return text ? [{ type: "paragraph", children: parseInline(text) }] : [];
  }
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }

    // 围栏代码（未闭合则把剩余全部作为代码，直到文末）。
    const fence = matchFenceOpen(line);
    if (fence) {
      const content: string[] = [];
      let j = i + 1;
      let closed = false;
      while (j < lines.length) {
        if (isFenceClose(lines[j], fence)) {
          closed = true;
          break;
        }
        content.push(lines[j]);
        j += 1;
      }
      blocks.push({ type: "code", lang: fence.lang, value: content.join("\n"), closed });
      i = closed ? j + 1 : lines.length;
      continue;
    }

    const heading = matchHeading(line);
    if (heading) {
      blocks.push({ type: "heading", level: heading.level, children: parseInline(heading.text) });
      i += 1;
      continue;
    }

    if (isHr(line)) {
      blocks.push({ type: "hr" });
      i += 1;
      continue;
    }

    if (/^ {0,3}>/.test(line)) {
      const inner: string[] = [];
      while (i < lines.length && /^ {0,3}>/.test(lines[i])) {
        inner.push(lines[i].replace(/^ {0,3}> ?/, ""));
        i += 1;
      }
      blocks.push({ type: "blockquote", children: parseBlocks(inner, depth + 1) });
      continue;
    }

    const lm = matchListMarker(line);
    if (lm) {
      const { block, next } = parseList(lines, i, depth);
      blocks.push(block);
      i = next > i ? next : i + 1;
      continue;
    }

    // 段落：连续非空且非块起始的行。
    const para: string[] = [];
    while (i < lines.length) {
      const l = lines[i];
      if (!l.trim()) break;
      if (para.length > 0 && isBlockStart(l)) break;
      para.push(l);
      i += 1;
    }
    const text = para.join("\n").trim();
    if (text) blocks.push({ type: "paragraph", children: parseInline(text) });
  }
  return blocks;
}

/** Markdown 文本 → 块级 AST。 */
export function parseMarkdown(src: string): MdBlock[] {
  return parseBlocks(toLines(src), 0);
}

/* ------------------------------------------------------------------ */
/* 行内解析                                                            */
/* ------------------------------------------------------------------ */

const ESCAPABLE = /[\\`*_{}\[\]()#+\-.!>~|]/;

/** 仅允许 http(s) 绝对地址，且不含空白/控制字符。 */
export function sanitizeHref(raw: string): string | null {
  let s = String(raw ?? "").trim();
  if (!s) return null;
  if (s.startsWith("<") && s.endsWith(">")) s = s.slice(1, -1).trim();
  if (!/^https?:\/\//i.test(s)) return null;
  if (/[\u0000-\u0020\u007f]/.test(s)) return null;
  if (s.length > 2048) return null;
  return s;
}

function pushText(out: MdInline[], value: string) {
  if (!value) return;
  const last = out[out.length - 1];
  if (last && last.type === "text") last.value += value;
  else out.push({ type: "text", value });
}

function findClosingBracket(text: string, start: number): number {
  // start 指向 '['；返回与之配对的 ']' 下标，找不到返回 -1。
  let level = 0;
  for (let i = start; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (ch === "`") {
      let run = 0;
      while (i + run < text.length && text[i + run] === "`") run += 1;
      let j = i + run;
      let found = -1;
      while (j < text.length) {
        if (text[j] === "`") {
          let r2 = 0;
          while (j + r2 < text.length && text[j + r2] === "`") r2 += 1;
          if (r2 === run) {
            found = j;
            break;
          }
          j += r2;
        } else {
          j += 1;
        }
      }
      if (found >= 0) {
        i = found + run - 1;
        continue;
      }
      i += run - 1;
      continue;
    }
    if (ch === "[") level += 1;
    else if (ch === "]") {
      level -= 1;
      if (level === 0) return i;
    }
  }
  return -1;
}

function parseLinkDestination(text: string, openParen: number): { dest: string; end: number } | null {
  const n = text.length;
  let i = openParen + 1;
  while (i < n && (text[i] === " " || text[i] === "\t" || text[i] === "\n")) i += 1;
  let dest = "";
  let end = -1;
  if (text[i] === "<") {
    let j = i + 1;
    let d = "";
    while (j < n && text[j] !== ">" && text[j] !== "\n") {
      if (text[j] === "\\" && j + 1 < n) {
        d += text[j + 1];
        j += 2;
      } else {
        d += text[j];
        j += 1;
      }
    }
    if (text[j] !== ">") return null;
    dest = d;
    j += 1;
    let depth = 0;
    while (j < n) {
      const c = text[j];
      if (c === "\\") {
        j += 2;
        continue;
      }
      if (c === "(") depth += 1;
      else if (c === ")") {
        if (depth === 0) {
          end = j;
          break;
        }
        depth -= 1;
      }
      j += 1;
    }
  } else {
    let depth = 0;
    let k = i;
    let raw = "";
    while (k < n) {
      const c = text[k];
      if (c === "\\") {
        if (k + 1 < n) raw += text[k + 1];
        k += 2;
        continue;
      }
      if (c === "(") {
        depth += 1;
        raw += c;
        k += 1;
        continue;
      }
      if (c === ")") {
        if (depth === 0) {
          end = k;
          break;
        }
        depth -= 1;
        raw += c;
        k += 1;
        continue;
      }
      raw += c;
      k += 1;
    }
    if (end < 0) return null;
    const trimmed = raw.trim();
    // 链接目标与可选 title 之间以空白分隔（title 忽略）。
    const ws = trimmed.search(/\s/);
    dest = ws >= 0 ? trimmed.slice(0, ws) : trimmed;
  }
  if (end < 0) return null;
  return { dest, end };
}

function findClosingRun(text: string, from: number, char: string, runLen: number, underscoreGuard: boolean): number {
  let j = from;
  while (j < text.length) {
    const c = text[j];
    if (c === "\\") {
      j += 2;
      continue;
    }
    if (c !== char) {
      j += 1;
      continue;
    }
    let r = 0;
    while (j + r < text.length && text[j + r] === char) r += 1;
    if (r === runLen) {
      const before = j > 0 ? text[j - 1] : "";
      const after = j + r < text.length ? text[j + r] : "";
      const beforeOk = before !== "" && !/\s/.test(before);
      const afterOk = !underscoreGuard || !/[A-Za-z0-9]/.test(after);
      if (beforeOk && afterOk) return j;
    }
    j += r;
  }
  return -1;
}

/**
 * 行内 Markdown → AST。所有 HTML 都作为普通文本保留（渲染时转义），
 * 所以 `<script>` 等只会显示为文字。
 */
export function parseInline(text: string, depth = 0): MdInline[] {
  const src = String(text ?? "");
  if (depth > MAX_INLINE_DEPTH) return [{ type: "text", value: src }];
  const out: MdInline[] = [];
  let buf = "";
  let i = 0;
  const n = src.length;

  const flush = () => {
    if (buf) {
      pushText(out, buf);
      buf = "";
    }
  };

  while (i < n) {
    const ch = src[i];

    if (ch === "\n") {
      flush();
      out.push({ type: "br" });
      i += 1;
      continue;
    }

    if (ch === "\\" && i + 1 < n && ESCAPABLE.test(src[i + 1])) {
      buf += src[i + 1];
      i += 2;
      continue;
    }

    // 行内代码
    if (ch === "`") {
      let run = 0;
      while (i + run < n && src[i + run] === "`") run += 1;
      let j = i + run;
      let found = -1;
      while (j < n) {
        if (src[j] === "`") {
          let r2 = 0;
          while (j + r2 < n && src[j + r2] === "`") r2 += 1;
          if (r2 === run) {
            found = j;
            break;
          }
          j += r2;
        } else {
          j += 1;
        }
      }
      if (found >= 0) {
        let code = src.slice(i + run, found).replace(/\n/g, " ");
        if (code.length >= 2 && code.startsWith(" ") && code.endsWith(" ") && code.trim() !== "") {
          code = code.slice(1, -1);
        }
        flush();
        out.push({ type: "code", value: code });
        i = found + run;
        continue;
      }
      buf += src.slice(i, i + run);
      i += run;
      continue;
    }

    // 图片语法 ![alt](url)：按字面文本保留，绝不生成 <img> 或自动加载外部资源。
    if (ch === "!" && src[i + 1] === "[") {
      const close = findClosingBracket(src, i + 1);
      if (close > 0 && src[close + 1] === "(") {
        const parsed = parseLinkDestination(src, close + 1);
        if (parsed) {
          buf += src.slice(i, parsed.end + 1);
          i = parsed.end + 1;
          continue;
        }
      }
      buf += "!";
      i += 1;
      continue;
    }

    // 链接 [label](http(s)://...)
    if (ch === "[") {
      const close = findClosingBracket(src, i);
      if (close > 0 && src[close + 1] === "(") {
        const parsed = parseLinkDestination(src, close + 1);
        if (parsed) {
          const href = sanitizeHref(parsed.dest);
          if (href) {
            flush();
            out.push({ type: "link", href, children: parseInline(src.slice(i + 1, close), depth + 1) });
            i = parsed.end + 1;
            continue;
          }
          // 非 http(s) 链接：整段按字面文本展示，不生成可点击元素。
          buf += src.slice(i, parsed.end + 1);
          i = parsed.end + 1;
          continue;
        }
      }
      buf += ch;
      i += 1;
      continue;
    }

    // 强调 / 粗体
    if (ch === "*" || ch === "_") {
      let run = 0;
      while (i + run < n && src[i + run] === ch) run += 1;
      const isUnderscore = ch === "_";
      const nextChar = src[i + run] ?? "";
      const prevChar = i > 0 ? src[i - 1] : "";
      const useLen = run >= 3 ? 3 : run >= 2 ? 2 : 1;
      const intrawordGuard = isUnderscore && useLen === 1;

      const nextIsSpace = nextChar === "" || /\s/.test(nextChar);
      const prevAlnum = /[A-Za-z0-9]/.test(prevChar);
      const nextAlnum = /[A-Za-z0-9]/.test(nextChar);

      if (!nextIsSpace && !(intrawordGuard && (prevAlnum || nextAlnum))) {
        const close = findClosingRun(src, i + useLen, ch, useLen, intrawordGuard);
        if (close > i + useLen) {
          const inner = src.slice(i + useLen, close);
          const children = parseInline(inner, depth + 1);
          flush();
          if (useLen === 3) out.push({ type: "strong", children: [{ type: "em", children }] });
          else if (useLen === 2) out.push({ type: "strong", children });
          else out.push({ type: "em", children });
          i = close + useLen;
          continue;
        }
      }
      buf += src.slice(i, i + run);
      i += run;
      continue;
    }

    buf += ch;
    i += 1;
  }
  flush();
  return out;
}

/* ------------------------------------------------------------------ */
/* 安全 HTML 渲染（可选；React 组件使用 AST 渲染）                       */
/* ------------------------------------------------------------------ */

export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderInlineHtml(nodes: MdInline[]): string {
  let out = "";
  for (const node of nodes) {
    switch (node.type) {
      case "text":
        out += escapeHtml(node.value);
        break;
      case "strong":
        out += `<strong>${renderInlineHtml(node.children)}</strong>`;
        break;
      case "em":
        out += `<em>${renderInlineHtml(node.children)}</em>`;
        break;
      case "code":
        out += `<code class="qs-md-inline-code">${escapeHtml(node.value)}</code>`;
        break;
      case "link": {
        const href = sanitizeHref(node.href);
        if (!href) {
          out += renderInlineHtml(node.children);
        } else {
          out += `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${renderInlineHtml(node.children)}</a>`;
        }
        break;
      }
      case "br":
        out += "<br/>";
        break;
      default:
        break;
    }
  }
  return out;
}

export function renderBlocksHtml(blocks: MdBlock[]): string {
  let out = "";
  for (const b of blocks) {
    switch (b.type) {
      case "paragraph":
        out += `<p>${renderInlineHtml(b.children)}</p>`;
        break;
      case "heading":
        out += `<h${b.level}>${renderInlineHtml(b.children)}</h${b.level}>`;
        break;
      case "code": {
        const cls = b.lang ? ` class="language-${escapeHtml(b.lang)}"` : "";
        out += `<pre class="qs-md-code"${b.closed ? "" : ' data-unclosed="true"'}><code${cls}>${escapeHtml(b.value)}</code></pre>`;
        break;
      }
      case "list": {
        const tag = b.ordered ? "ol" : "ul";
        const startAttr = b.ordered && b.start !== 1 ? ` start="${b.start}"` : "";
        out += `<${tag}${startAttr}>`;
        for (const item of b.items) {
          out += `<li>${renderInlineHtml(item.children)}${renderBlocksHtml(item.sub)}</li>`;
        }
        out += `</${tag}>`;
        break;
      }
      case "blockquote":
        out += `<blockquote>${renderBlocksHtml(b.children)}</blockquote>`;
        break;
      case "hr":
        out += "<hr/>";
        break;
      default:
        break;
    }
  }
  return out;
}

/** Markdown → 安全 HTML 字符串（无原始 HTML、无 img、链接带 noopener noreferrer）。 */
export function renderMarkdown(src: string): string {
  return renderBlocksHtml(parseMarkdown(src));
}
