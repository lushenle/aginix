import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import type { SearchStatus } from "../../lib/types";

export interface SearchHistoryEntry {
  id: string;
  query: string;
  hitCount: number;
  status: SearchStatus;
  latencyMs: number;
  requestId: string;
  timestamp: number;
  answerMode?: boolean;
}

const MAX_HISTORY_ITEMS = 25;

interface SearchHistoryContextValue {
  entries: SearchHistoryEntry[];
  addEntry: (entry: Omit<SearchHistoryEntry, "id" | "timestamp">) => void;
  clearHistory: () => void;
}

const SearchHistoryContext = createContext<SearchHistoryContextValue | null>(null);

// Intentionally kept strictly in React memory (never persisted to localStorage or IndexedDB)
// so queries and answers vanish automatically when signing out or closing the tab.
export function SearchHistoryProvider({ children }: { children: ReactNode }) {
  const [entries, setEntries] = useState<SearchHistoryEntry[]>([]);

  const addEntry = useCallback((entry: Omit<SearchHistoryEntry, "id" | "timestamp">) => {
    setEntries((prev) => {
      const next: SearchHistoryEntry = {
        ...entry,
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        timestamp: Date.now(),
      };
      return [next, ...prev].slice(0, MAX_HISTORY_ITEMS);
    });
  }, []);

  const clearHistory = useCallback(() => {
    setEntries([]);
  }, []);

  const value = useMemo(
    () => ({ entries, addEntry, clearHistory }),
    [addEntry, clearHistory, entries],
  );

  return (
    <SearchHistoryContext.Provider value={value}>{children}</SearchHistoryContext.Provider>
  );
}

export function useSearchHistory(): SearchHistoryContextValue {
  const ctx = useContext(SearchHistoryContext);
  if (!ctx) {
    throw new Error("useSearchHistory must be used inside SearchHistoryProvider");
  }
  return ctx;
}
