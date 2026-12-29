import { useEffect, useState, type FormEvent } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { useI18n } from "../i18n";

export interface PaginationProps {
  page: number;
  pageSize: number;
  total: number;
  maxOffset?: number;
  pageSizeOptions?: number[];
  loading?: boolean;
  compact?: boolean;
  embedded?: boolean;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
}

type PageToken = number | "ellipsis-left" | "ellipsis-right";

function buildPageTokens(current: number, totalPages: number): PageToken[] {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, idx) => idx + 1);
  }
  const tokens: PageToken[] = [1];
  if (current <= 3) {
    tokens.push(2, 3, 4, "ellipsis-right", totalPages);
    return tokens;
  }
  if (current >= totalPages - 2) {
    tokens.push("ellipsis-left", totalPages - 3, totalPages - 2, totalPages - 1, totalPages);
    return tokens;
  }
  tokens.push("ellipsis-left", current - 1, current, current + 1, "ellipsis-right", totalPages);
  return tokens;
}

const DEFAULT_PAGE_SIZE_OPTIONS = [10, 20, 50, 100];

export function Pagination({
  page,
  pageSize,
  total,
  maxOffset,
  pageSizeOptions = DEFAULT_PAGE_SIZE_OPTIONS,
  loading = false,
  compact = false,
  embedded = true,
  onPageChange,
  onPageSizeChange,
}: PaginationProps) {
  const { t } = useI18n();
  const [jumpValue, setJumpValue] = useState("");

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const maxReachablePage =
    maxOffset != null && maxOffset >= 0
      ? Math.min(totalPages, Math.floor(maxOffset / pageSize) + 1)
      : totalPages;
  const isCapped = maxReachablePage < totalPages;
  const safePage = Math.min(Math.max(1, page), maxReachablePage);

  useEffect(() => {
    setJumpValue("");
  }, [safePage, pageSize]);

  if (total <= 0) {
    return null;
  }

  const start = (safePage - 1) * pageSize + 1;
  const end = Math.min(total, safePage * pageSize);
  const tokens = buildPageTokens(safePage, maxReachablePage);
  const normalizedOptions = pageSizeOptions.includes(pageSize)
    ? pageSizeOptions
    : [...pageSizeOptions, pageSize].sort((a, b) => a - b);

  const handleJumpSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (loading) return;
    const parsed = Number.parseInt(jumpValue.trim(), 10);
    if (!Number.isFinite(parsed)) {
      return;
    }
    const target = Math.min(maxReachablePage, Math.max(1, parsed));
    setJumpValue("");
    if (target !== safePage) {
      onPageChange(target);
    }
  };

  const containerClass = embedded
    ? "border-t border-slate-200 bg-slate-50/60 px-4 py-3"
    : "rounded-2xl border border-slate-200 bg-white px-4 py-3 shadow-xs";

  const jumpUnit = t("pagination.jumpUnit");

  return (
    <nav
      aria-label={t("pagination.navLabel")}
      className={`flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600 ${containerClass}`}
    >
      <div className="flex flex-wrap items-center gap-2.5">
        <span className="font-medium text-slate-600">
          {compact
            ? t("pagination.summaryCompact", { total })
            : t("pagination.summary", { total, start, end })}
        </span>
        <label className="inline-flex items-center gap-1.5">
          <span className="sr-only">{t("pagination.pageSizeLabel")}</span>
          <select
            aria-label={t("pagination.pageSizeLabel")}
            disabled={loading}
            value={pageSize}
            onChange={(e) => {
              const nextSize = Number.parseInt(e.target.value, 10);
              if (Number.isFinite(nextSize) && nextSize > 0 && nextSize !== pageSize) {
                onPageSizeChange(nextSize);
              }
            }}
            className="rounded-lg border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 focus:border-indigo-500 focus:outline-none disabled:opacity-60"
          >
            {normalizedOptions.map((opt) => (
              <option key={opt} value={opt}>
                {t("pagination.pageSizeOption", { size: opt })}
              </option>
            ))}
          </select>
        </label>
        {isCapped && (
          <span className="text-[11px] text-amber-700">
            {t("pagination.maxOffsetHint", { maxPage: maxReachablePage })}
          </span>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          aria-label={t("pagination.prev")}
          disabled={loading || safePage <= 1}
          onClick={() => onPageChange(safePage - 1)}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50"
        >
          <ChevronLeft className="h-3.5 w-3.5" />
          {!compact && <span>{t("pagination.prev")}</span>}
        </button>

        {compact ? (
          <span className="px-1.5 font-mono text-[11px] font-medium text-slate-700">
            {safePage} / {maxReachablePage}
          </span>
        ) : (
          <div className="flex items-center gap-1">
            {tokens.map((token) =>
              typeof token === "number" ? (
                <button
                  key={token}
                  type="button"
                  disabled={loading}
                  aria-current={token === safePage ? "page" : undefined}
                  onClick={() => {
                    if (token !== safePage) {
                      onPageChange(token);
                    }
                  }}
                  className={`min-w-[28px] rounded-lg border px-2 py-1 text-center font-mono text-xs font-medium transition disabled:opacity-50 ${
                    token === safePage
                      ? "border-slate-900 bg-slate-900 text-white"
                      : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                  }`}
                >
                  {token}
                </button>
              ) : (
                <span key={token} aria-hidden="true" className="px-1 text-slate-400">
                  …
                </span>
              ),
            )}
          </div>
        )}

        <button
          type="button"
          aria-label={t("pagination.next")}
          disabled={loading || safePage >= maxReachablePage}
          onClick={() => onPageChange(safePage + 1)}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50"
        >
          {!compact && <span>{t("pagination.next")}</span>}
          <ChevronRight className="h-3.5 w-3.5" />
        </button>

        <form
          noValidate
          onSubmit={handleJumpSubmit}
          className="ml-1 inline-flex items-center gap-1"
        >
          <span className="text-slate-500">{t("pagination.jumpLabel")}</span>
          <input
            type="number"
            min={1}
            max={maxReachablePage}
            inputMode="numeric"
            disabled={loading || maxReachablePage <= 1}
            aria-label={t("pagination.jumpInputAria")}
            value={jumpValue}
            onChange={(e) => setJumpValue(e.target.value)}
            placeholder={String(safePage)}
            className="w-12 rounded-lg border border-slate-300 bg-white px-2 py-1 text-center font-mono text-xs text-slate-800 focus:border-indigo-500 focus:outline-none disabled:bg-slate-100 disabled:opacity-60"
          />
          {jumpUnit && <span className="text-slate-500">{jumpUnit}</span>}
          <button
            type="submit"
            disabled={loading || maxReachablePage <= 1 || !jumpValue.trim()}
            className="rounded-lg border border-slate-300 bg-white px-2 py-1 font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50"
          >
            {t("pagination.jumpButton")}
          </button>
        </form>
      </div>
    </nav>
  );
}
