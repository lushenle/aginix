import { Fragment, type ReactNode } from "react";
import type { PublicCitation, PublicSearchHit } from "../lib/types";

export interface MarkdownAnswerProps {
  content: string;
  hits: PublicSearchHit[];
  citations: PublicCitation[];
  highlightedDocId: string | null;
  citationTooltip: string;
  onCitationClick: (documentId: string) => void;
}

interface InlineContext {
  hits: PublicSearchHit[];
  citations: PublicCitation[];
  highlightedDocId: string | null;
  citationTooltip: string;
  onCitationClick: (documentId: string) => void;
}

function isSafeHref(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return (
      parsed.protocol === "https:" ||
      parsed.protocol === "http:" ||
      parsed.protocol === "mailto:"
    );
  } catch {
    return false;
  }
}

function resolveCitationDocId(
  sourceNum: number,
  hits: PublicSearchHit[],
  citations: PublicCitation[],
): string | null {
  if (sourceNum < 1) return null;
  return hits[sourceNum - 1]?.id ?? citations[sourceNum - 1]?.document_id ?? null;
}

const INLINE_TOKEN_SOURCE =
  "(`[^`\\n]+`)|(\\[\\d+\\])|(\\[[^\\]\\n]+\\]\\([^)\\s]+\\))|(\\*\\*[^*\\n]+?\\*\\*)|(~~[^~\\n]+?~~)|(\\*(?!\\s)[^*\\n]+?(?<!\\s)\\*)";
const MAX_INLINE_DEPTH = 4;

function renderInline(
  text: string,
  ctx: InlineContext,
  keyPrefix: string,
  depth = 0,
): ReactNode[] {
  if (depth >= MAX_INLINE_DEPTH) {
    return [<Fragment key={`${keyPrefix}-plain`}>{text}</Fragment>];
  }
  const tokenRe = new RegExp(INLINE_TOKEN_SOURCE, "g");
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(
        <Fragment key={`${keyPrefix}-t-${lastIndex}`}>
          {text.slice(lastIndex, match.index)}
        </Fragment>,
      );
    }

    const token = match[0];
    const tokenKey = `${keyPrefix}-m-${match.index}`;

    if (match[1]) {
      // Inline code: do not interpret citations or emphasis inside code spans.
      nodes.push(
        <code
          key={tokenKey}
          className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[12px] text-slate-800"
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (match[2]) {
      // Inline citation badge [1]
      const num = Number.parseInt(token.slice(1, -1), 10);
      const targetDocId = resolveCitationDocId(num, ctx.hits, ctx.citations);
      if (!targetDocId) {
        nodes.push(<Fragment key={tokenKey}>{token}</Fragment>);
      } else {
        const isActive = ctx.highlightedDocId === targetDocId;
        nodes.push(
          <button
            key={tokenKey}
            type="button"
            title={ctx.citationTooltip}
            onClick={() => ctx.onCitationClick(targetDocId)}
            className={`mx-0.5 inline-flex items-center rounded px-1.5 py-0.5 font-mono text-xs font-semibold transition ${
              isActive
                ? "bg-indigo-600 text-white"
                : "bg-indigo-50 text-indigo-700 hover:bg-indigo-100"
            }`}
          >
            {token}
          </button>,
        );
      }
    } else if (match[3]) {
      // Markdown link [label](url)
      const splitIdx = token.indexOf("](");
      const label = token.slice(1, splitIdx);
      const href = token.slice(splitIdx + 2, -1);
      if (isSafeHref(href)) {
        nodes.push(
          <a
            key={tokenKey}
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            className="font-medium text-indigo-600 underline decoration-indigo-300 underline-offset-2 hover:text-indigo-500"
          >
            {renderInline(label, ctx, `${tokenKey}-lbl`, depth + 1)}
          </a>,
        );
      } else {
        nodes.push(<Fragment key={tokenKey}>{label}</Fragment>);
      }
    } else if (match[4]) {
      // Bold **text**
      nodes.push(
        <strong key={tokenKey} className="font-semibold text-slate-900">
          {renderInline(token.slice(2, -2), ctx, `${tokenKey}-b`, depth + 1)}
        </strong>,
      );
    } else if (match[5]) {
      // Strikethrough ~~text~~
      nodes.push(
        <del key={tokenKey} className="text-slate-500">
          {renderInline(token.slice(2, -2), ctx, `${tokenKey}-s`, depth + 1)}
        </del>,
      );
    } else if (match[6]) {
      // Italic *text*
      nodes.push(
        <em key={tokenKey} className="italic">
          {renderInline(token.slice(1, -1), ctx, `${tokenKey}-i`, depth + 1)}
        </em>,
      );
    }

    lastIndex = tokenRe.lastIndex;
  }

  if (lastIndex < text.length) {
    nodes.push(
      <Fragment key={`${keyPrefix}-tail-${lastIndex}`}>{text.slice(lastIndex)}</Fragment>,
    );
  }

  return nodes;
}

function renderMultilineInline(lines: string[], ctx: InlineContext, keyPrefix: string): ReactNode[] {
  const out: ReactNode[] = [];
  lines.forEach((line, idx) => {
    if (idx > 0) {
      out.push(<br key={`${keyPrefix}-br-${idx}`} />);
    }
    out.push(...renderInline(line, ctx, `${keyPrefix}-l-${idx}`));
  });
  return out;
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|")) trimmed = trimmed.slice(0, -1);
  return trimmed.split("|").map((cell) => cell.trim());
}

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("-")) return false;
  const cells = splitTableRow(trimmed);
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell));
}

function isBlockStart(lines: string[], idx: number): boolean {
  const line = lines[idx];
  if (!line.trim()) return true;
  if (/^\s*```/.test(line)) return true;
  if (/^\s{0,3}#{1,6}\s+/.test(line)) return true;
  if (/^\s{0,3}([-*_])\1{2,}\s*$/.test(line)) return true;
  if (/^\s{0,3}>\s?/.test(line)) return true;
  if (/^\s*[-*+]\s+/.test(line)) return true;
  if (/^\s*\d+\.\s+/.test(line)) return true;
  if (line.includes("|") && idx + 1 < lines.length && isTableSeparator(lines[idx + 1])) {
    return true;
  }
  return false;
}

export function MarkdownAnswer({
  content,
  hits,
  citations,
  highlightedDocId,
  citationTooltip,
  onCitationClick,
}: MarkdownAnswerProps) {
  const ctx: InlineContext = {
    hits,
    citations,
    highlightedDocId,
    citationTooltip,
    onCitationClick,
  };

  const lines = content.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (!line.trim()) {
      i += 1;
      continue;
    }

    // Fenced code block (supports unclosed fences while SSE is still streaming)
    const fenceMatch = /^\s*```([^\s`]*)\s*$/.exec(line);
    if (fenceMatch) {
      const lang = fenceMatch[1] || "";
      const codeLines: string[] = [];
      const startIdx = i;
      i += 1;
      while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && /^\s*```\s*$/.test(lines[i])) {
        i += 1;
      }
      blocks.push(
        <div
          key={`code-${startIdx}`}
          className="overflow-hidden rounded-xl border border-slate-200 bg-slate-900 text-slate-100"
        >
          {lang && (
            <div className="border-b border-slate-800 bg-slate-950/60 px-3 py-1 font-mono text-[11px] text-slate-400">
              {lang}
            </div>
          )}
          <pre className="overflow-x-auto p-3 font-mono text-xs leading-5">
            <code>{codeLines.join("\n")}</code>
          </pre>
        </div>,
      );
      continue;
    }

    // Heading (# to ######)
    const headingMatch = /^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/.exec(line);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const text = headingMatch[2];
      const key = `h-${i}`;
      const children = renderInline(text, ctx, key);
      if (level === 1) {
        blocks.push(
          <h1 key={key} className="text-base font-semibold text-slate-900">
            {children}
          </h1>,
        );
      } else if (level === 2) {
        blocks.push(
          <h2 key={key} className="text-[15px] font-semibold text-slate-900">
            {children}
          </h2>,
        );
      } else if (level === 3) {
        blocks.push(
          <h3 key={key} className="text-sm font-semibold text-slate-900">
            {children}
          </h3>,
        );
      } else {
        blocks.push(
          <h4 key={key} className="text-sm font-medium text-slate-800">
            {children}
          </h4>,
        );
      }
      i += 1;
      continue;
    }

    // Horizontal rule
    if (/^\s{0,3}([-*_])\1{2,}\s*$/.test(line)) {
      blocks.push(<hr key={`hr-${i}`} className="border-slate-200" />);
      i += 1;
      continue;
    }

    // Blockquote
    if (/^\s{0,3}>\s?/.test(line)) {
      const quoteLines: string[] = [];
      const startIdx = i;
      while (i < lines.length && /^\s{0,3}>\s?/.test(lines[i])) {
        quoteLines.push(lines[i].replace(/^\s{0,3}>\s?/, ""));
        i += 1;
      }
      blocks.push(
        <blockquote
          key={`bq-${startIdx}`}
          className="border-l-2 border-indigo-300 bg-slate-50/80 py-1.5 pl-3 pr-2 text-slate-700"
        >
          {renderMultilineInline(quoteLines, ctx, `bq-${startIdx}`)}
        </blockquote>,
      );
      continue;
    }

    // GFM Table
    if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const startIdx = i;
      const headers = splitTableRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      blocks.push(
        <div
          key={`tbl-${startIdx}`}
          className="overflow-x-auto rounded-xl border border-slate-200"
        >
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50">
              <tr>
                {headers.map((header, hIdx) => (
                  <th
                    key={`th-${startIdx}-${hIdx}`}
                    className="px-3 py-2 font-semibold text-slate-700"
                  >
                    {renderInline(header, ctx, `th-${startIdx}-${hIdx}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 bg-white">
              {rows.map((row, rIdx) => (
                <tr key={`tr-${startIdx}-${rIdx}`}>
                  {headers.map((_, cIdx) => (
                    <td key={`td-${startIdx}-${rIdx}-${cIdx}`} className="px-3 py-2 text-slate-700">
                      {renderInline(row[cIdx] ?? "", ctx, `td-${startIdx}-${rIdx}-${cIdx}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const startIdx = i;
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*+]\s+/, ""));
        i += 1;
      }
      blocks.push(
        <ul key={`ul-${startIdx}`} className="list-disc space-y-1 pl-5">
          {items.map((item, idx) => (
            <li key={`li-${startIdx}-${idx}`}>
              {renderInline(item, ctx, `ul-${startIdx}-${idx}`)}
            </li>
          ))}
        </ul>,
      );
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const startIdx = i;
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
        i += 1;
      }
      blocks.push(
        <ol key={`ol-${startIdx}`} className="list-decimal space-y-1 pl-5">
          {items.map((item, idx) => (
            <li key={`oli-${startIdx}-${idx}`}>
              {renderInline(item, ctx, `ol-${startIdx}-${idx}`)}
            </li>
          ))}
        </ol>,
      );
      continue;
    }

    // Paragraph
    const startIdx = i;
    const paraLines: string[] = [line];
    i += 1;
    while (i < lines.length && !isBlockStart(lines, i)) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push(
      <p key={`p-${startIdx}`}>{renderMultilineInline(paraLines, ctx, `p-${startIdx}`)}</p>,
    );
  }

  return <div className="mt-3 space-y-2.5 text-sm leading-6 text-slate-800">{blocks}</div>;
}
