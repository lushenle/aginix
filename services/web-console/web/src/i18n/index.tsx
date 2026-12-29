import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { enUS } from "./locales/en-US";
import { zhCN, type MessageKey } from "./locales/zh-CN";

export type Locale = "zh-CN" | "en-US";
export type { MessageKey };

const LOCALE_STORAGE_KEY = "aginix.ui.locale";

const dictionaries: Record<Locale, Record<MessageKey, string>> = {
  "zh-CN": zhCN,
  "en-US": enUS,
};

function detectInitialLocale(): Locale {
  if (typeof window !== "undefined") {
    try {
      const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
      if (saved === "zh-CN" || saved === "en-US") {
        return saved;
      }
    } catch {
      // Ignore storage restrictions.
    }
    if (typeof navigator !== "undefined" && navigator.language) {
      return navigator.language.toLowerCase().startsWith("zh") ? "zh-CN" : "en-US";
    }
  }
  return "zh-CN";
}

interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: (key: MessageKey, params?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({
  children,
  initialLocale,
}: {
  children: ReactNode;
  initialLocale?: Locale;
}) {
  const [locale, setLocaleState] = useState<Locale>(() => initialLocale ?? detectInitialLocale());

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = locale;
    }
    if (typeof window !== "undefined") {
      try {
        window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
      } catch {
        // Ignore storage restrictions.
      }
    }
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
  }, []);

  const t = useCallback(
    (key: MessageKey, params?: Record<string, string | number>): string => {
      const template = dictionaries[locale][key] ?? key;
      if (!params) {
        return template;
      }
      return template.replace(/\{(\w+)\}/g, (_match, name: string) => {
        const value = params[name];
        return value !== undefined ? String(value) : `{${name}}`;
      });
    },
    [locale],
  );

  const value = useMemo(() => ({ locale, setLocale, t }), [locale, setLocale, t]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used inside I18nProvider");
  }
  return ctx;
}

export function LanguageSwitcher() {
  const { locale, setLocale, t } = useI18n();
  return (
    <div
      role="group"
      aria-label={t("app.language.label")}
      className="inline-flex items-center rounded-lg border border-slate-200 bg-white p-0.5 text-xs font-medium shadow-xs"
    >
      <button
        type="button"
        onClick={() => setLocale("zh-CN")}
        aria-pressed={locale === "zh-CN"}
        className={`rounded-md px-2.5 py-1 transition ${
          locale === "zh-CN"
            ? "bg-slate-900 text-white"
            : "text-slate-600 hover:text-slate-900"
        }`}
      >
        {t("app.language.zh")}
      </button>
      <button
        type="button"
        onClick={() => setLocale("en-US")}
        aria-pressed={locale === "en-US"}
        className={`rounded-md px-2.5 py-1 transition ${
          locale === "en-US"
            ? "bg-slate-900 text-white"
            : "text-slate-600 hover:text-slate-900"
        }`}
      >
        {t("app.language.en")}
      </button>
    </div>
  );
}
