import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type SyntheticEvent,
} from 'react';
import {
  AlertCircle,
  ArrowRight,
  Bookmark,
  Building2,
  Check,
  Copy,
  ExternalLink,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { lookupKnownBrand } from '../../data/knownBrands';
import { SearchPrivacyStrip, ToolModePills, ToolModeStrip } from './toolModes';
import type {
  AvailabilityGroupId,
  AvailabilityState,
  AvailabilityStreamEvent,
  DomainAvailabilityItem,
  PreBuyAuditBundle,
  SavedDomainEntry,
} from '../../types/availability';

interface AvailabilityCheckerProps {
  apiBaseUrl?: string;
}

type StatusFilter = 'all' | 'available' | 'unknown' | 'taken';

const EXTENSION_GROUPS: ReadonlyArray<{
  id: AvailabilityGroupId;
  label: string;
  count: number;
}> = [
  { id: 'popular', label: 'Popular', count: 18 },
  { id: 'business', label: 'Business', count: 15 },
  { id: 'tech', label: 'Tech', count: 15 },
  { id: 'shop', label: 'Shop', count: 15 },
  { id: 'creative', label: 'Creative', count: 15 },
] as const;

const TOTAL_CURATED_TLDS = 78;

const SAVED_STORAGE_KEY = 'dc_saved_domains_v1';
const DEBOUNCE_MS = 450;
const SINGLE_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function readSavedDomains(): SavedDomainEntry[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = window.localStorage.getItem(SAVED_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as SavedDomainEntry[]) : [];
  } catch {
    return [];
  }
}

function writeSavedDomains(items: SavedDomainEntry[]): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(SAVED_STORAGE_KEY, JSON.stringify(items));
  } catch {
    // ignore storage quota errors
  }
  window.dispatchEvent(new CustomEvent('dc-saved-domains-change'));
}

function cleanQueryPreview(raw: string): string {
  let c = raw.trim().toLowerCase();
  c = c.replace(/^https?:\/\//, '');
  c = c.split(/[/?#]/)[0] ?? '';
  c = c.replace(/:\d+$/, '');
  c = c.replace(/^www\./, '');
  c = c.replace(/\.+$/, '');
  return c;
}

function isAutoSearchable(raw: string): boolean {
  const c = cleanQueryPreview(raw);
  if (c.length < 2) return false;
  if (!c.includes('.')) {
    return SINGLE_LABEL_RE.test(c);
  }
  const parts = c.split('.');
  const last = parts[parts.length - 1] ?? '';
  return (
    last.length >= 2 &&
    /^[a-z]+$/.test(last) &&
    parts.every((p) => p.length > 0 && SINGLE_LABEL_RE.test(p))
  );
}

function primaryDomainColorClass(state: AvailabilityState | null): string {
  if (state === 'available') return 'text-[#2A7A00] dark:text-[#B7F52A]';
  if (state === 'taken') return 'text-[#C81E1E] dark:text-[#F85149]';
  if (state === 'unknown') return 'text-[#9A6700] dark:text-[#F5C423]';
  return 'text-[#52524E] dark:text-[#9B9A92]';
}

export default function AvailabilityChecker({ apiBaseUrl }: AvailabilityCheckerProps) {
  const rawApiBase = apiBaseUrl ?? (import.meta.env.PUBLIC_API_URL as string | undefined);
  const resolvedApiBase = (
    rawApiBase !== undefined ? rawApiBase : import.meta.env.DEV ? 'http://localhost:8787' : ''
  ).replace(/\/+$/, '');

  const [query, setQuery] = useState('');
  const [streaming, setStreaming] = useState(false);
  const [coldStartNotice, setColdStartNotice] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expectedDomains, setExpectedDomains] = useState<string[]>([]);
  const [primaryDomainKey, setPrimaryDomainKey] = useState<string | null>(null);
  const [selectedDomain, setSelectedDomain] = useState<string | null>(null);
  const [itemsByDomain, setItemsByDomain] = useState<Record<string, DomainAvailabilityItem>>({});
  const [durationMs, setDurationMs] = useState<number | null>(null);
  const [lastSearched, setLastSearched] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [groupDomains, setGroupDomains] = useState<Partial<Record<AvailabilityGroupId, string[]>>>({});
  const [activeCategory, setActiveCategory] = useState<'all' | AvailabilityGroupId>('all');
  const [loadingGroup, setLoadingGroup] = useState<AvailabilityGroupId | null>(null);
  const [copiedPrimary, setCopiedPrimary] = useState(false);
  const [ownershipByDomain, setOwnershipByDomain] = useState<Record<string, 'owner' | 'buyer'>>({});
  const [preBuyByDomain, setPreBuyByDomain] = useState<Record<string, PreBuyAuditBundle>>({});
  const [preBuyLoadingDomain, setPreBuyLoadingDomain] = useState<string | null>(null);

  const [savedDomains, setSavedDomains] = useState<SavedDomainEntry[]>([]);

  const abortRef = useRef<AbortController | null>(null);
  const groupAbortRef = useRef<AbortController | null>(null);
  const coldStartRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const skipNextDebounceRef = useRef(false);

  const hasResults = expectedDomains.length > 0;
  const isActive = query.trim().length > 0 || hasResults || streaming;

  // Toggle idle centered hero <-> active results on this island's ancestor #dc-hero-shell
  useEffect(() => {
    const shell = rootRef.current?.closest('#dc-hero-shell');
    if (shell) {
      shell.setAttribute('data-active-search', String(isActive));
    }
  }, [isActive]);

  useEffect(() => {
    setSavedDomains(readSavedDomains());
    const syncSaved = () => setSavedDomains(readSavedDomains());
    const onStorage = (e: StorageEvent) => {
      if (!e.key || e.key === SAVED_STORAGE_KEY) syncSaved();
    };
    window.addEventListener('dc-saved-domains-change', syncSaved);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener('dc-saved-domains-change', syncSaved);
      window.removeEventListener('storage', onStorage);
      abortRef.current?.abort();
      groupAbortRef.current?.abort();
      if (coldStartRef.current) clearTimeout(coldStartRef.current);
    };
  }, []);

  const savedSet = useMemo(
    () => new Set(savedDomains.map((s) => s.domain)),
    [savedDomains]
  );

  const toggleSaveDomain = useCallback((item: DomainAvailabilityItem) => {
    setSavedDomains((prev) => {
      const exists = prev.some((s) => s.domain === item.domain);
      const next = exists
        ? prev.filter((s) => s.domain !== item.domain)
        : [
            {
              domain: item.domain,
              availability: item.availability,
              verificationSource: item.verificationSource,
              registrar: item.registrar,
              historyNote: 'Saved from Search',
              savedAt: new Date().toISOString(),
            },
            ...prev,
          ];
      writeSavedDomains(next);
      return next;
    });
  }, []);

  const handleCopyPrimary = useCallback(async (domain: string) => {
    try {
      await navigator.clipboard.writeText(domain);
      setCopiedPrimary(true);
      setTimeout(() => setCopiedPrimary(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  }, []);

  const fetchPreBuyForDomain = useCallback(
    async (domain: string) => {
      if (!domain || preBuyByDomain[domain] || preBuyLoadingDomain === domain) return;
      setPreBuyLoadingDomain(domain);
      try {
        const res = await fetch(
          `${resolvedApiBase}/api/v1/prebuy?domain=${encodeURIComponent(domain)}`,
          { method: 'GET' }
        );
        if (!res.ok) return;
        const data = (await res.json()) as PreBuyAuditBundle;
        setPreBuyByDomain((prev) => ({ ...prev, [domain]: data }));
      } catch {
        // Ignore transient network errors for lazy tile audit
      } finally {
        setPreBuyLoadingDomain((prev) => (prev === domain ? null : prev));
      }
    },
    [preBuyByDomain, preBuyLoadingDomain, resolvedApiBase]
  );

  const handleSelectExtension = useCallback(
    (domain: string) => {
      setSelectedDomain(domain);
      void fetchPreBuyForDomain(domain);
    },
    [fetchPreBuyForDomain]
  );

  const runSearch = useCallback(
    async (rawInput: string) => {
      const trimmed = rawInput.trim();
      if (!trimmed) {
        setError('Enter a domain or brand name.');
        return;
      }

      abortRef.current?.abort();
      groupAbortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setStreaming(true);
      setLoadingGroup(null);
      setError(null);
      setColdStartNotice(false);
      setDurationMs(null);
      setLastSearched(trimmed);
      setStatusFilter('all');
      setActiveCategory('all');
      setGroupDomains({});
      setOwnershipByDomain({});
      setPreBuyByDomain({});
      setPreBuyLoadingDomain(null);

      if (coldStartRef.current) clearTimeout(coldStartRef.current);
      coldStartRef.current = setTimeout(() => {
        setColdStartNotice(true);
      }, 3_000);

      try {
        const res = await fetch(
          `${resolvedApiBase}/api/v1/availability?query=${encodeURIComponent(trimmed)}`,
          {
            method: 'GET',
            headers: { Accept: 'application/x-ndjson' },
            signal: controller.signal,
          }
        );

        if (coldStartRef.current) {
          clearTimeout(coldStartRef.current);
          coldStartRef.current = null;
        }
        setColdStartNotice(false);

        if (!res.ok) {
          let message = 'Could not check that domain right now. Please try again.';
          try {
            const payload = (await res.json()) as { message?: string };
            if (payload.message) message = payload.message;
          } catch {
            // keep default message
          }
          setError(message);
          setStreaming(false);
          return;
        }

        const reader = res.body?.getReader();
        if (!reader) {
          setError('Live results are not supported in this browser.');
          setStreaming(false);
          return;
        }

        const decoder = new TextDecoder();
        let buffer = '';

        const handleEvent = (ev: AvailabilityStreamEvent) => {
          if (ev.type === 'meta') {
            setExpectedDomains(ev.domains);
            setGroupDomains({ popular: ev.domains });
            setPrimaryDomainKey(ev.primaryDomain);
            setSelectedDomain(ev.primaryDomain);
            setItemsByDomain({});
          } else if (ev.type === 'availability') {
            setItemsByDomain((prev) => ({ ...prev, [ev.data.domain]: ev.data }));
          } else if (ev.type === 'history') {
            setItemsByDomain((prev) => {
              const existing = prev[ev.domain];
              if (!existing) return prev;
              return {
                ...prev,
                [ev.domain]: {
                  ...existing,
                  history: ev.history,
                  historyPending: false,
                  historyLoaded: true,
                },
              };
            });
          } else if (ev.type === 'prebuy') {
            setPreBuyByDomain((prev) => ({
              ...prev,
              [ev.domain]: {
                domain: ev.domain,
                history: ev.history,
                safeBrowsing: ev.safeBrowsing,
                dnsThreatFilters: ev.dnsThreatFilters,
                certHistory: ev.certHistory,
                verdict: ev.verdict,
              },
            }));
            setItemsByDomain((prev) => {
              const existing = prev[ev.domain];
              if (!existing) return prev;
              return {
                ...prev,
                [ev.domain]: {
                  ...existing,
                  history: ev.history,
                  historyPending: false,
                  historyLoaded: true,
                },
              };
            });
          } else if (ev.type === 'done') {
            setDurationMs(ev.durationMs);
          }
        };

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          let nl = buffer.indexOf('\n');
          while (nl !== -1) {
            const line = buffer.slice(0, nl).trim();
            buffer = buffer.slice(nl + 1);
            if (line) handleEvent(JSON.parse(line) as AvailabilityStreamEvent);
            nl = buffer.indexOf('\n');
          }
        }

        const tail = buffer.trim();
        if (tail) {
          handleEvent(JSON.parse(tail) as AvailabilityStreamEvent);
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return;
        }
        setError('Could not reach the server. Check your connection and try again.');
      } finally {
        if (coldStartRef.current) {
          clearTimeout(coldStartRef.current);
          coldStartRef.current = null;
        }
        setColdStartNotice(false);
        setStreaming(false);
      }
    },
    [resolvedApiBase]
  );

  const loadExtensionGroup = useCallback(
    async (group: AvailabilityGroupId, opts?: { keepAllView?: boolean }) => {
      if (group === 'popular' || groupDomains[group]) {
        setActiveCategory(opts?.keepAllView ? 'all' : group);
        return;
      }
      const baseQuery = (lastSearched || query).trim();
      if (!baseQuery) return;

      groupAbortRef.current?.abort();
      const controller = new AbortController();
      groupAbortRef.current = controller;

      setLoadingGroup(group);
      setError(null);
      if (!opts?.keepAllView) {
        setActiveCategory(group);
      }

      try {
        const res = await fetch(
          `${resolvedApiBase}/api/v1/availability?query=${encodeURIComponent(baseQuery)}&group=${group}`,
          {
            method: 'GET',
            headers: { Accept: 'application/x-ndjson' },
            signal: controller.signal,
          }
        );

        if (!res.ok) {
          let message = 'Could not load more extensions right now. Please try again.';
          try {
            const payload = (await res.json()) as { message?: string };
            if (payload.message) message = payload.message;
          } catch {
            // keep default message
          }
          setError(message);
          return;
        }

        const reader = res.body?.getReader();
        if (!reader) {
          setError('Live results are not supported in this browser.');
          return;
        }

        const decoder = new TextDecoder();
        let buffer = '';

        const handleGroupEvent = (ev: AvailabilityStreamEvent) => {
          if (ev.type === 'meta') {
            setGroupDomains((prev) => ({ ...prev, [group]: ev.domains }));
            setExpectedDomains((prev) => {
              const next = [...prev];
              for (const d of ev.domains) {
                if (!next.includes(d)) next.push(d);
              }
              return next;
            });
          } else if (ev.type === 'availability') {
            setItemsByDomain((prev) => ({ ...prev, [ev.data.domain]: ev.data }));
          }
        };

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          let nl = buffer.indexOf('\n');
          while (nl !== -1) {
            const line = buffer.slice(0, nl).trim();
            buffer = buffer.slice(nl + 1);
            if (line) handleGroupEvent(JSON.parse(line) as AvailabilityStreamEvent);
            nl = buffer.indexOf('\n');
          }
        }

        const tail = buffer.trim();
        if (tail) {
          handleGroupEvent(JSON.parse(tail) as AvailabilityStreamEvent);
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setError('Could not load more extensions. Check your connection and try again.');
      } finally {
        setLoadingGroup((prev) => (prev === group ? null : prev));
      }
    },
    [groupDomains, lastSearched, query, resolvedApiBase]
  );

  // Hydrate from URL ?query= or ?domain= on initial load
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    const preset = params.get('query') ?? params.get('domain');
    if (preset && preset.trim()) {
      skipNextDebounceRef.current = true;
      setQuery(preset.trim());
      void runSearch(preset.trim());
    }
  }, [runSearch]);

  // Real-time debounced instant search as the user types
  useEffect(() => {
    if (skipNextDebounceRef.current) {
      skipNextDebounceRef.current = false;
      return;
    }

    const trimmed = query.trim();
    if (!trimmed) {
      abortRef.current?.abort();
      groupAbortRef.current?.abort();
      setExpectedDomains([]);
      setGroupDomains({});
      setActiveCategory('all');
      setLoadingGroup(null);
      setItemsByDomain({});
      setPrimaryDomainKey(null);
      setSelectedDomain(null);
      setError(null);
      setDurationMs(null);
      setStreaming(false);
      setStatusFilter('all');
      setOwnershipByDomain({});
      setPreBuyByDomain({});
      setPreBuyLoadingDomain(null);
      return;
    }

    if (!isAutoSearchable(trimmed)) {
      return;
    }

    const timer = setTimeout(() => {
      void runSearch(trimmed);
    }, DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [query, runSearch]);

  const handleSubmit = (e: SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    void runSearch(query);
  };

  const handleClearInput = () => {
    abortRef.current?.abort();
    groupAbortRef.current?.abort();
    setQuery('');
    setExpectedDomains([]);
    setGroupDomains({});
    setActiveCategory('all');
    setLoadingGroup(null);
    setItemsByDomain({});
    setPrimaryDomainKey(null);
    setSelectedDomain(null);
    setError(null);
    setDurationMs(null);
    setStreaming(false);
    setStatusFilter('all');
    setOwnershipByDomain({});
    setPreBuyByDomain({});
    setPreBuyLoadingDomain(null);
    inputRef.current?.focus();
  };

  const orderedItems = useMemo(
    () =>
      expectedDomains
        .map((domain) => ({ domain, item: itemsByDomain[domain] ?? null }))
        .filter((entry) => entry.domain.length > 0),
    [expectedDomains, itemsByDomain]
  );

  const categoryScopedItems = useMemo(() => {
    if (activeCategory === 'all') return orderedItems;
    const targetDomains = groupDomains[activeCategory];
    if (!targetDomains) return [];
    const targetSet = new Set(targetDomains);
    return orderedItems.filter((e) => targetSet.has(e.domain));
  }, [orderedItems, activeCategory, groupDomains]);

  const counts = useMemo(() => {
    let available = 0;
    let taken = 0;
    let unknown = 0;
    let resolved = 0;
    for (const entry of categoryScopedItems) {
      if (!entry.item) continue;
      resolved++;
      if (entry.item.availability === 'available') available++;
      else if (entry.item.availability === 'taken') taken++;
      else unknown++;
    }
    return {
      total: categoryScopedItems.length,
      resolved,
      available,
      taken,
      unknown,
    };
  }, [categoryScopedItems]);

  const filteredItems = useMemo(() => {
    if (statusFilter === 'all') return categoryScopedItems;
    return categoryScopedItems.filter((e) => e.item?.availability === statusFilter);
  }, [categoryScopedItems, statusFilter]);

  const nextUnloadedGroup = useMemo(
    () => EXTENSION_GROUPS.find((g) => g.id !== 'popular' && !groupDomains[g.id]) ?? null,
    [groupDomains]
  );

  const primaryEntry = useMemo(() => {
    if (orderedItems.length === 0) return null;
    const target = selectedDomain ?? primaryDomainKey;
    if (target) {
      const found = orderedItems.find((e) => e.domain === target);
      if (found) return found;
    }
    return orderedItems[0]!;
  }, [orderedItems, selectedDomain, primaryDomainKey]);

  /* =========================================================================
     STATE A: IDLE (Top folder-tab strip + framed Neo-Brutalist input bar)
     ========================================================================= */
  if (!isActive) {
    return (
      <div ref={rootRef} className="mx-auto w-full max-w-3xl">
        <div className="dc-command-box">
          <ToolModePills activeMode="search" currentDomain={query.trim()} />
          <form onSubmit={handleSubmit} noValidate>
            <label htmlFor="domain-availability-input" className="sr-only">
              Type a domain or brand idea...
            </label>
            <div className="flex flex-col border-2 border-[#111111] bg-white shadow-[4px_4px_0px_#111111] sm:flex-row dark:border-[#353530] dark:bg-[#1A1A18] dark:shadow-[4px_4px_0px_#000000] dark:focus-within:border-[#B7F52A]">
              <div className="relative min-w-0 flex-1">
                <input
                  ref={inputRef}
                  id="domain-availability-input"
                  type="text"
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="Type a domain or brand idea..."
                  spellCheck={false}
                  autoComplete="off"
                  autoFocus
                  className="h-14 w-full border-0 bg-transparent px-4 pr-10 font-mono text-base text-[#111111] placeholder:text-[#52524E]/75 focus:outline-none sm:text-lg dark:text-[#F5F4EF] dark:placeholder:text-[#7D7C74]"
                />
                {query.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClearInput}
                    aria-label="Clear search"
                    className="absolute right-3 top-1/2 flex h-7 w-7 -translate-y-1/2 cursor-pointer items-center justify-center text-[#52524E] hover:text-[#111111] dark:hover:text-[#F5F4EF]"
                  >
                    <X className="h-4 w-4" aria-hidden="true" />
                  </button>
                )}
              </div>

              <button
                type="submit"
                className="inline-flex h-14 shrink-0 cursor-pointer items-center justify-center gap-2 border-t-2 border-[#111111] bg-[#B7F52A] px-6 font-display text-sm font-bold text-[#111111] transition-colors hover:bg-[#C6F854] sm:border-t-0 sm:border-l-2 sm:text-base dark:border-[#B7F52A]"
              >
                <span>Run a check</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>
            </div>
          </form>
        </div>

        <SearchPrivacyStrip />

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2 border-2 border-[#111111] border-l-[6px] border-l-[#C81E1E] bg-white p-3 text-sm text-[#111111] dark:border-[#353530] dark:border-l-[#DC2626] dark:bg-[#1A1A18]"
          >
            <AlertCircle
              className="mt-0.5 h-4 w-4 shrink-0 text-[#C81E1E] dark:text-[#FCA5A5]"
              aria-hidden="true"
            />
            <span>{error}</span>
          </div>
        )}
      </div>
    );
  }

  /* =========================================================================
     STATE B: ACTIVE AVAILABILITY VIEW (Hardware rail + Verdict card + 2-col tiles)
     ========================================================================= */
  const pctAvail = counts.total > 0 ? (counts.available / counts.total) * 100 : 0;
  const pctUnknown = counts.total > 0 ? (counts.unknown / counts.total) * 100 : 0;
  const pctTaken = counts.total > 0 ? (counts.taken / counts.total) * 100 : 0;

  return (
    <div ref={rootRef} className="w-full space-y-5">
      {/* 1. Hardware Rail Switcher */}
      <ToolModeStrip
        activeMode="search"
        currentDomain={primaryEntry?.domain ?? query.trim()}
      />

      {/* 2. Framed Query Bar */}
      <div className="flex flex-wrap items-center gap-3">
        <form onSubmit={handleSubmit} noValidate className="flex min-w-0 flex-1 max-w-2xl items-stretch">
          <label htmlFor="domain-availability-input" className="sr-only">
            Type a domain or brand idea...
          </label>
          <div className="relative min-w-0 flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#52524E]"
              aria-hidden="true"
            />
            <input
              ref={inputRef}
              id="domain-availability-input"
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                if (error) setError(null);
              }}
              placeholder="Type a domain or brand idea..."
              spellCheck={false}
              autoComplete="off"
              autoFocus
              className="h-11 w-full border-2 border-[#111111] bg-white pl-10 pr-16 font-mono text-sm text-[#111111] placeholder:text-[#52524E]/75 focus:outline-none sm:text-base dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#F5F4EF] dark:focus:border-[#B7F52A]"
            />
            <div className="absolute right-2.5 top-1/2 flex -translate-y-1/2 items-center gap-1">
              {streaming && (
                <Loader2
                  className="h-4 w-4 animate-spin text-[#52524E]"
                  aria-label="Checking extensions"
                />
              )}
              {query.length > 0 && (
                <button
                  type="button"
                  onClick={handleClearInput}
                  aria-label="Clear search"
                  className="flex h-7 w-7 cursor-pointer items-center justify-center text-[#52524E] transition-colors hover:text-[#111111] dark:hover:text-[#F5F4EF]"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              )}
            </div>
          </div>
          <button
            type="submit"
            className="inline-flex h-11 shrink-0 cursor-pointer items-center border-2 border-l-0 border-[#111111] bg-[#B7F52A] px-4 font-display text-xs font-bold text-[#111111] hover:bg-[#C6F854] sm:text-sm dark:border-[#B7F52A]"
          >
            Check
          </button>
        </form>
      </div>

        {/* Cold-Start Transparency Notice */}
        {coldStartNotice && (
          <div className="flex items-center gap-2 border-2 border-[#111111] bg-[#FFD026] px-4 py-2.5 text-xs font-bold text-[#111111] dark:border-[#F5C423]">
            <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
            <span>Waking up server. First check can take 30 to 50 seconds.</span>
          </div>
        )}

        {/* Error Banner */}
        {error && !streaming && (
          <div
            role="alert"
            className="flex flex-col gap-3 border-2 border-[#111111] border-l-[6px] border-l-[#C81E1E] bg-white p-4 sm:flex-row sm:items-center sm:justify-between dark:border-[#353530] dark:border-l-[#DC2626] dark:bg-[#1A1A18]"
          >
            <div className="flex items-start gap-2.5 text-sm text-[#111111]">
              <AlertCircle
                className="mt-0.5 h-5 w-5 shrink-0 text-[#C81E1E] dark:text-[#FCA5A5]"
                aria-hidden="true"
              />
              <div>
                <div className="font-semibold">Could not complete check</div>
                <p className="mt-0.5 text-xs text-[#2A2A28] sm:text-sm">{error}</p>
              </div>
            </div>
            {lastSearched && (
              <button
                type="button"
                onClick={() => void runSearch(lastSearched)}
                className="brutal-btn brutal-btn-secondary min-h-[36px] shrink-0 px-3.5 text-xs"
              >
                <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Try again</span>
              </button>
            )}
          </div>
        )}

        {/* 3. Primary Verdict Card (Context-aware for Open / Corporate / Taken domains) */}
        {primaryEntry && (() => {
          const primaryState = primaryEntry.item?.availability ?? null;
          const primaryBrand = primaryState !== 'available' ? lookupKnownBrand(primaryEntry.domain) : null;
          const ownershipChoice = ownershipByDomain[primaryEntry.domain];

          return (
            <section
              aria-label={`Primary verdict for ${primaryEntry.domain}`}
              className={`brutal-card p-5 sm:p-6 ${
                primaryState === 'available'
                  ? 'border-l-[6px] border-l-[#2A7A00] dark:border-l-[#B7F52A]'
                  : primaryState === 'taken'
                    ? primaryBrand
                      ? 'border-l-[6px] border-l-[#111111] dark:border-l-[#B7F52A]'
                      : 'border-l-[6px] border-l-[#C81E1E] dark:border-l-[#DC2626]'
                    : 'border-l-[6px] border-l-[#C98A00] dark:border-l-[#F5C423]'
              }`}
            >
              <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                <div className="min-w-0 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    {primaryEntry.item ? (
                      <span
                        className={`brutal-badge ${
                          primaryState === 'available'
                            ? 'status-PASS'
                            : primaryState === 'taken'
                              ? 'status-FAIL'
                              : 'status-WARN'
                        }`}
                      >
                        {primaryState === 'available'
                          ? 'OPEN'
                          : primaryState === 'taken'
                            ? 'REGISTERED'
                            : 'UNCONFIRMED'}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 font-mono text-xs text-[#52524E]">
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        <span>Checking...</span>
                      </span>
                    )}
                    {primaryState === 'taken' && primaryBrand && (
                      <span className="brutal-badge gap-1 border-[#111111] bg-[#111111] text-[#F7F6F2] dark:border-[#4A4A43] dark:bg-[#232320] dark:text-[#F5F4EF]">
                        <Building2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                        <span>ESTABLISHED BRAND</span>
                      </span>
                    )}
                    <span className="font-mono text-[11px] uppercase tracking-wider text-[#52524E]">
                      {primaryState === 'taken' && primaryBrand
                        ? primaryBrand.category
                        : 'Selected domain'}
                    </span>
                  </div>

                  <h2
                    className={`break-all font-mono text-2xl font-bold leading-tight tracking-tight sm:text-4xl ${primaryDomainColorClass(
                      primaryState
                    )}`}
                  >
                    {primaryEntry.domain}
                  </h2>

                  {primaryEntry.item && (
                    <p className="text-xs leading-relaxed text-[#2A2A28] sm:text-sm dark:text-[#D6D5CE]">
                      {primaryState === 'available' ? (
                        'No active registration found. Confirm pricing at a registrar, or check History for past snapshots before buying.'
                      ) : primaryState === 'taken' && primaryBrand ? (
                        <>
                          <strong className="font-semibold text-[#111111] dark:text-[#F5F4EF]">
                            {primaryEntry.domain} belongs to {primaryBrand.brand}.
                          </strong>{' '}
                          This is an established brand and isn&apos;t available to register.
                          Technical checks are collapsed below.
                        </>
                      ) : primaryState === 'taken' ? (
                        <>
                          <strong className="font-semibold text-[#111111] dark:text-[#F5F4EF]">
                            Sorry, {primaryEntry.domain} is already registered.
                          </strong>{' '}
                          Confirm whether you own this domain below to unlock site health checks, or
                          browse other open extensions.
                        </>
                      ) : (
                        'Status could not be confirmed automatically. Verify directly at a registrar.'
                      )}
                    </p>
                  )}

                  {primaryState === 'taken' && primaryBrand && (
                    <div className="pt-1">
                      <a
                        href={`/domain-health-checker?domain=${encodeURIComponent(primaryEntry.domain)}&inspect=1`}
                        className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-[#52524E] underline underline-offset-4 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#B7F52A]"
                      >
                        <span>View public DNS &amp; SSL &rarr;</span>
                      </a>
                    </div>
                  )}
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  {primaryEntry.item && (
                    <button
                      type="button"
                      aria-pressed={savedSet.has(primaryEntry.item.domain)}
                      onClick={() => toggleSaveDomain(primaryEntry.item!)}
                      className={`brutal-btn h-10 px-3.5 text-xs ${
                        savedSet.has(primaryEntry.item.domain)
                          ? 'brutal-btn-primary'
                          : 'brutal-btn-secondary'
                      }`}
                    >
                      <Bookmark
                        className={`h-3.5 w-3.5 shrink-0 ${
                          savedSet.has(primaryEntry.item.domain) ? 'fill-current' : ''
                        }`}
                        aria-hidden="true"
                      />
                      <span>{savedSet.has(primaryEntry.item.domain) ? 'Saved' : 'Save'}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={() => void handleCopyPrimary(primaryEntry.domain)}
                    className="brutal-btn brutal-btn-secondary h-10 px-3.5 text-xs"
                  >
                    {copiedPrimary ? (
                      <>
                        <Check className="h-3.5 w-3.5 shrink-0 text-[#2A7A00] dark:text-[#B7F52A]" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>

                  <a
                    href={`/domain-research?domain=${encodeURIComponent(primaryEntry.domain)}`}
                    className="brutal-btn brutal-btn-dark h-10 px-4 text-xs"
                  >
                    <span>Check History</span>
                    <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  </a>
                </div>
              </div>

              {/* Pre-Buy Risk & Reputation Truth Bar (Surfaced directly on /) */}
              {primaryEntry.item && (() => {
                const prebuy = preBuyByDomain[primaryEntry.domain];
                const isPreBuyLoading =
                  !prebuy && (streaming || preBuyLoadingDomain === primaryEntry.domain);
                const reportUrl =
                  prebuy?.safeBrowsing.transparencyReportUrl ??
                  `https://transparencyreport.google.com/safe-browsing/search?url=${encodeURIComponent(primaryEntry.domain)}`;
                const waybackUrl =
                  prebuy?.history.waybackUrl ??
                  primaryEntry.item.history.waybackUrl ??
                  `https://web.archive.org/web/*/${encodeURIComponent(primaryEntry.domain)}`;
                const crtShUrl =
                  prebuy?.certHistory.crtShUrl ??
                  `https://ctlogs.dev/search?q=${encodeURIComponent(primaryEntry.domain)}`;

                const verdictBadgeClass =
                  prebuy?.verdict.level === 'high_risk'
                    ? 'status-FAIL'
                    : prebuy?.verdict.level === 'review'
                      ? 'status-WARN'
                      : prebuy?.verdict.level === 'clean'
                        ? 'status-PASS'
                        : 'status-UNAVAILABLE';

                const sb = prebuy?.safeBrowsing;
                const df = prebuy?.dnsThreatFilters;
                const hist = prebuy?.history ?? primaryEntry.item.history;
                const ct = prebuy?.certHistory;

                return (
                  <div className="mt-4 border-t-2 border-[#111111]/15 pt-4 dark:border-[#353530]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        {prebuy?.verdict.level === 'high_risk' ? (
                          <ShieldAlert className="h-4 w-4 shrink-0 text-[#C81E1E] dark:text-[#F85149]" aria-hidden="true" />
                        ) : (
                          <ShieldCheck className="h-4 w-4 shrink-0 text-[#2A7A00] dark:text-[#B7F52A]" aria-hidden="true" />
                        )}
                        <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#111111] dark:text-[#F5F4EF]">
                          Pre-Buy Risk &amp; Reputation
                        </span>
                        {prebuy ? (
                          <span className={`brutal-badge ${verdictBadgeClass}`}>
                            {prebuy.verdict.label}
                          </span>
                        ) : isPreBuyLoading ? (
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#52524E]">
                            <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                            <span>Checking reputation &amp; history...</span>
                          </span>
                        ) : null}
                      </div>

                      <a
                        href={`/safe-browsing-checker?domain=${encodeURIComponent(primaryEntry.domain)}`}
                        className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#52524E] underline underline-offset-4 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#B7F52A]"
                      >
                        <span>Full Safe Browsing check</span>
                        <ArrowRight className="h-3 w-3" aria-hidden="true" />
                      </a>
                    </div>

                    {prebuy && (
                      <p className="mt-1.5 text-xs text-[#2A2A28] dark:text-[#D6D5CE]">
                        {prebuy.verdict.summary}
                      </p>
                    )}

                    <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                      {/* 1. Google Safe Browsing */}
                      <a
                        href={reportUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={`flex flex-col justify-between gap-1 border-2 p-2.5 transition-colors hover:border-[#111111] dark:hover:border-[#B7F52A] ${
                          sb?.status === 'flagged'
                            ? 'border-[#C81E1E] bg-[#FF4D4D]/10 dark:border-[#DC2626]'
                            : 'border-[#111111]/20 bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#232320]'
                        }`}
                      >
                        <span className="flex items-center justify-between gap-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E]">
                          <span>Google Safe Browsing</span>
                          <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                        </span>
                        <span
                          className={`font-mono text-xs font-bold ${
                            sb?.status === 'flagged'
                              ? 'text-[#C81E1E] dark:text-[#FCA5A5]'
                              : sb?.status === 'clean'
                                ? 'text-[#2A7A00] dark:text-[#B7F52A]'
                                : 'text-[#111111] dark:text-[#E5E4DE]'
                          }`}
                        >
                          {sb?.status === 'flagged'
                            ? `FLAGGED (${sb.threats.length})`
                            : sb?.status === 'clean'
                              ? 'Clean'
                              : isPreBuyLoading
                                ? 'Checking...'
                                : 'Verify on Google'}
                        </span>
                      </a>

                      {/* 2. DNS Threat Filters + URLhaus/OpenPhish */}
                      <div
                        className={`flex flex-col justify-between gap-1 border-2 p-2.5 ${
                          df?.status === 'blocked' || primaryEntry.item.safety.status === 'flagged'
                            ? 'border-[#C81E1E] bg-[#FF4D4D]/10 dark:border-[#DC2626]'
                            : 'border-[#111111]/20 bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#232320]'
                        }`}
                      >
                        <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E]">
                          Threat Filters &amp; Feeds
                        </span>
                        <span
                          className={`font-mono text-xs font-bold ${
                            df?.status === 'blocked' || primaryEntry.item.safety.status === 'flagged'
                              ? 'text-[#C81E1E] dark:text-[#FCA5A5]'
                              : df?.status === 'clean'
                                ? 'text-[#2A7A00] dark:text-[#B7F52A]'
                                : 'text-[#111111] dark:text-[#E5E4DE]'
                          }`}
                        >
                          {primaryEntry.item.safety.status === 'flagged'
                            ? `Flagged (${primaryEntry.item.safety.sources.join(', ')})`
                            : df?.status === 'blocked'
                              ? `Blocked (${df.blockedBy.length})`
                              : df?.status === 'clean'
                                ? 'Clean (1.1.1.2 + Quad9)'
                                : isPreBuyLoading
                                  ? 'Checking...'
                                  : 'Unavailable'}
                        </span>
                      </div>

                      {/* 3. Wayback Archive */}
                      <a
                        href={waybackUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={`flex flex-col justify-between gap-1 border-2 p-2.5 transition-colors hover:border-[#111111] dark:hover:border-[#B7F52A] ${
                          (hist.suspiciousPathCount ?? 0) >= 3
                            ? 'border-[#C81E1E] bg-[#FF4D4D]/10 dark:border-[#DC2626]'
                            : hist.status === 'found'
                              ? 'border-[#C98A00]/70 bg-[#FFD026]/15 dark:border-[#F5C423]/60'
                              : 'border-[#111111]/20 bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#232320]'
                        }`}
                      >
                        <span className="flex items-center justify-between gap-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E]">
                          <span>Wayback Archive</span>
                          <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                        </span>
                        <span className="font-mono text-xs font-bold text-[#111111] dark:text-[#F5F4EF]">
                          {(hist.suspiciousPathCount ?? 0) >= 3
                            ? `${hist.suspiciousPathCount} spam paths`
                            : hist.status === 'found'
                              ? hist.firstYear && hist.lastYear
                                ? hist.firstYear === hist.lastYear
                                  ? `Archived ${hist.firstYear}`
                                  : `${hist.firstYear} to ${hist.lastYear}`
                                : 'Past site found'
                              : hist.status === 'none'
                                ? 'No snapshots'
                                : isPreBuyLoading
                                  ? 'Checking...'
                                  : 'Open archive'}
                        </span>
                      </a>

                      {/* 4. SSL Cert Transparency History (ctlogs.dev) */}
                      <a
                        href={crtShUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={`flex flex-col justify-between gap-1 border-2 p-2.5 transition-colors hover:border-[#111111] dark:hover:border-[#B7F52A] ${
                          ct?.hasSubdomainBurst
                            ? 'border-[#C98A00]/70 bg-[#FFD026]/15 dark:border-[#F5C423]/60'
                            : 'border-[#111111]/20 bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#232320]'
                        }`}
                      >
                        <span className="flex items-center justify-between gap-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E]">
                          <span>SSL Cert History</span>
                          <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                        </span>
                        <span className="font-mono text-xs font-bold text-[#111111] dark:text-[#F5F4EF]">
                          {ct?.status === 'found'
                            ? `${ct.totalCerts} certs${ct.uniqueSubdomainCount > 0 ? ` · ${ct.uniqueSubdomainCount} subs` : ''}`
                            : ct?.status === 'none'
                              ? '0 past certs'
                              : isPreBuyLoading
                                ? 'Checking...'
                                : 'Open CT logs'}
                        </span>
                      </a>
                    </div>
                  </div>
                );
              })()}

              {/* Context-aware ownership & next-step strip for non-corporate registered domains */}
              {primaryState === 'taken' && !primaryBrand && (
                <div className="mt-4 flex flex-col gap-3 border-t-2 border-[#111111]/12 pt-4 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between dark:border-[#353530]">
                  {!ownershipChoice ? (
                    <>
                      <span className="text-xs font-bold text-[#111111] sm:text-sm dark:text-[#F5F4EF]">
                        Is this your domain?
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() =>
                            setOwnershipByDomain((prev) => ({
                              ...prev,
                              [primaryEntry.domain]: 'owner',
                            }))
                          }
                          className="brutal-btn brutal-btn-primary h-9 px-3.5 text-xs"
                        >
                          <span>Yes, this is my domain</span>
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setOwnershipByDomain((prev) => ({
                              ...prev,
                              [primaryEntry.domain]: 'buyer',
                            }))
                          }
                          className="brutal-btn brutal-btn-secondary h-9 px-3.5 text-xs"
                        >
                          <span>No, I am looking to buy</span>
                        </button>
                      </div>
                    </>
                  ) : ownershipChoice === 'owner' ? (
                    <>
                      <div className="flex flex-wrap items-center gap-2.5 text-xs">
                        <span className="font-bold text-[#111111] dark:text-[#F5F4EF]">
                          Owner tools for {primaryEntry.domain}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            setOwnershipByDomain((prev) => {
                              const next = { ...prev };
                              delete next[primaryEntry.domain];
                              return next;
                            })
                          }
                          className="cursor-pointer font-mono text-[11px] font-semibold text-[#52524E] underline underline-offset-2 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#F5F4EF]"
                        >
                          Change
                        </button>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <a
                          href={`/domain-health-checker?domain=${encodeURIComponent(primaryEntry.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-primary h-9 px-3.5 text-xs"
                        >
                          <span>Run Health Check</span>
                          <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        </a>
                        <a
                          href={`/bulk-dns-checker?domain=${encodeURIComponent(primaryEntry.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                        >
                          <span>DNS &amp; MX</span>
                        </a>
                        <a
                          href={`/bulk-ssl-checker?domain=${encodeURIComponent(primaryEntry.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                        >
                          <span>SSL Certs</span>
                        </a>
                        <a
                          href={`/bulk-spf-dmarc-checker?domain=${encodeURIComponent(primaryEntry.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                        >
                          <span>SPF &amp; DMARC</span>
                        </a>
                        <a
                          href={`/domain-redirect-checker?domain=${encodeURIComponent(primaryEntry.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                        >
                          <span>Redirects</span>
                        </a>
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="flex flex-wrap items-center gap-2.5 text-xs">
                        <span className="font-medium text-[#2A2A28] dark:text-[#D6D5CE]">
                          Showing available extensions below.
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            setOwnershipByDomain((prev) => ({
                              ...prev,
                              [primaryEntry.domain]: 'owner',
                            }))
                          }
                          className="cursor-pointer font-mono text-[11px] font-semibold text-[#52524E] underline underline-offset-2 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#F5F4EF]"
                        >
                          Actually, I own this
                        </button>
                      </div>
                      <a
                        href={`/domain-health-checker?domain=${encodeURIComponent(primaryEntry.domain)}&inspect=1`}
                        className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-[#52524E] underline underline-offset-4 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#B7F52A]"
                      >
                        <span>View public DNS &amp; SSL &rarr;</span>
                      </a>
                    </>
                  )}
                </div>
              )}
            </section>
          );
        })()}

        {/* 4. Telemetry & Filter Console */}
        {hasResults && (
          <div className="border-2 border-[#111111] bg-white p-3.5 space-y-3 dark:border-[#353530] dark:bg-[#1A1A18]">
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-mono text-xs font-bold uppercase tracking-wider text-[#111111] dark:text-[#F5F4EF]">
                  {streaming || loadingGroup
                    ? `CHECKING ${counts.resolved}/${counts.total}`
                    : `${counts.total} CHECKED · ${counts.available} OPEN · ${counts.taken} REGISTERED`}
                </span>
                {durationMs !== null && !streaming && !loadingGroup && activeCategory === 'all' && (
                  <span className="font-mono text-[11px] tabular-nums text-[#52524E]">
                    ({(durationMs / 1000).toFixed(1)}s)
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter extensions by status">
                <button
                  type="button"
                  aria-pressed={statusFilter === 'all'}
                  onClick={() => setStatusFilter('all')}
                  className={`inline-flex cursor-pointer items-center gap-1.5 border-2 px-2.5 py-1 font-mono text-[11px] font-bold transition-colors ${
                    statusFilter === 'all'
                      ? 'border-[#111111] bg-[#111111] text-[#B7F52A] dark:border-[#B7F52A] dark:bg-[#B7F52A] dark:text-[#111111]'
                      : 'border-[#111111]/20 bg-[#F7F6F2] text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#232320] dark:text-[#D6D5CE]'
                  }`}
                >
                  <span>All</span>
                  <span className="tabular-nums">{counts.total}</span>
                </button>

                <button
                  type="button"
                  aria-pressed={statusFilter === 'available'}
                  onClick={() => setStatusFilter('available')}
                  className={`inline-flex cursor-pointer items-center gap-1.5 border-2 px-2.5 py-1 font-mono text-[11px] font-bold transition-colors ${
                    statusFilter === 'available'
                      ? 'border-[#111111] bg-[#B7F52A] text-[#111111] dark:border-[#B7F52A]'
                      : 'border-[#111111]/20 bg-[#F7F6F2] text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#232320] dark:text-[#D6D5CE]'
                  }`}
                >
                  <span>Open</span>
                  <span className="tabular-nums">{counts.available}</span>
                </button>

                <button
                  type="button"
                  aria-pressed={statusFilter === 'unknown'}
                  onClick={() => setStatusFilter('unknown')}
                  className={`inline-flex cursor-pointer items-center gap-1.5 border-2 px-2.5 py-1 font-mono text-[11px] font-bold transition-colors ${
                    statusFilter === 'unknown'
                      ? 'border-[#111111] bg-[#FFD026] text-[#111111] dark:border-[#F5C423] dark:bg-[#F5C423]'
                      : 'border-[#111111]/20 bg-[#F7F6F2] text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#232320] dark:text-[#D6D5CE]'
                  }`}
                >
                  <span>Unconfirmed</span>
                  <span className="tabular-nums">{counts.unknown}</span>
                </button>

                <button
                  type="button"
                  aria-pressed={statusFilter === 'taken'}
                  onClick={() => setStatusFilter('taken')}
                  className={`inline-flex cursor-pointer items-center gap-1.5 border-2 px-2.5 py-1 font-mono text-[11px] font-bold transition-colors ${
                    statusFilter === 'taken'
                      ? 'border-[#C81E1E] bg-[#C81E1E] text-white dark:border-[#DC2626] dark:bg-[#DC2626]'
                      : 'border-[#111111]/20 bg-[#F7F6F2] text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#232320] dark:text-[#D6D5CE]'
                  }`}
                >
                  <span>Registered</span>
                  <span className="tabular-nums">{counts.taken}</span>
                </button>
              </div>
            </div>

            <div
              className="flex h-2.5 w-full overflow-hidden border-2 border-[#111111] bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#141412]"
              aria-hidden="true"
            >
              {pctAvail > 0 && (
                <div
                  className="h-full bg-[#2A7A00] transition-all duration-200 dark:bg-[#B7F52A]"
                  style={{ width: `${pctAvail}%` }}
                />
              )}
              {pctUnknown > 0 && (
                <div
                  className="h-full bg-[#C98A00] transition-all duration-200 dark:bg-[#F5C423]"
                  style={{ width: `${pctUnknown}%` }}
                />
              )}
              {pctTaken > 0 && (
                <div
                  className="h-full bg-[#C81E1E] transition-all duration-200 dark:bg-[#DC2626]"
                  style={{ width: `${pctTaken}%` }}
                />
              )}
            </div>

            <div
              role="tablist"
              aria-label="Extension categories"
              className="flex flex-wrap items-center gap-1.5 border-t border-[#111111]/10 pt-2.5 dark:border-[#353530]"
            >
              <button
                type="button"
                role="tab"
                aria-selected={activeCategory === 'all'}
                onClick={() => setActiveCategory('all')}
                className={`inline-flex cursor-pointer items-center gap-1.5 border px-2.5 py-1 font-mono text-[11px] font-semibold transition-colors ${
                  activeCategory === 'all'
                    ? 'border-[#111111] bg-[#111111] text-[#B7F52A] dark:border-[#B7F52A] dark:bg-[#B7F52A] dark:text-[#111111]'
                    : 'border-[#111111]/20 bg-[#F7F6F2] text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#232320] dark:text-[#D6D5CE]'
                }`}
              >
                <span>All loaded</span>
                <span className="tabular-nums">({orderedItems.length})</span>
              </button>

              {EXTENSION_GROUPS.map((group) => {
                const isLoaded = Boolean(groupDomains[group.id]);
                const isLoadingThis = loadingGroup === group.id;
                const isSelected = activeCategory === group.id;
                return (
                  <button
                    key={group.id}
                    type="button"
                    role="tab"
                    aria-selected={isSelected}
                    disabled={streaming || (loadingGroup !== null && !isLoadingThis)}
                    onClick={() => void loadExtensionGroup(group.id)}
                    className={`inline-flex cursor-pointer items-center gap-1.5 border px-2.5 py-1 font-mono text-[11px] font-semibold transition-colors disabled:opacity-50 ${
                      isSelected
                        ? 'border-[#111111] bg-[#B7F52A] text-[#111111] dark:border-[#B7F52A]'
                        : isLoaded
                          ? 'border-[#111111]/35 bg-white text-[#111111] hover:border-[#111111] dark:border-[#4A4A43] dark:bg-[#232320] dark:text-[#F5F4EF]'
                          : 'border-dashed border-[#111111]/30 bg-transparent text-[#52524E] hover:border-solid hover:border-[#111111] hover:text-[#111111] dark:border-[#4A4A43] dark:text-[#9B9A92] dark:hover:border-[#B7F52A] dark:hover:text-[#F5F4EF]'
                    }`}
                  >
                    {isLoadingThis && (
                      <Loader2 className="h-3 w-3 shrink-0 animate-spin" aria-hidden="true" />
                    )}
                    <span>{group.label}</span>
                    <span className="tabular-nums opacity-75">
                      {isLoaded ? groupDomains[group.id]?.length ?? group.count : `+${group.count}`}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* 5. 2-Column Framed Neo-Brutalist Extension Cards */}
        {hasResults && (
          filteredItems.length === 0 ? (
            <div className="border-2 border-dashed border-[#111111]/25 bg-white p-6 text-center text-sm text-[#52524E] dark:border-[#353530] dark:bg-[#1A1A18]">
              No extensions match this filter yet.
            </div>
          ) : (
            <ul
              aria-label="Extension availability results"
              className="grid grid-cols-1 gap-2.5 md:grid-cols-2"
            >
              {filteredItems.map(({ domain, item }) => {
                const isSelected = primaryEntry?.domain === domain;
                const isSaved = savedSet.has(domain);
                const stripeClass =
                  item?.availability === 'available'
                    ? 'border-l-4 border-l-[#2A7A00] dark:border-l-[#B7F52A]'
                    : item?.availability === 'taken'
                      ? 'border-l-4 border-l-[#C81E1E] dark:border-l-[#DC2626]'
                      : item?.availability === 'unknown'
                        ? 'border-l-4 border-l-[#C98A00] dark:border-l-[#F5C423]'
                        : 'border-l-4 border-l-[#9B9A92]';

                return (
                  <li
                    key={domain}
                    className={`flex items-center justify-between gap-3 border-2 bg-white px-3.5 py-2.5 transition-all dark:bg-[#1A1A18] ${stripeClass} ${
                      isSelected
                        ? 'border-[#111111] shadow-[3px_3px_0px_#111111] dark:border-[#B7F52A] dark:shadow-[3px_3px_0px_#000000]'
                        : 'border-[#111111]/25 hover:border-[#111111] dark:border-[#353530] dark:hover:border-[#4A4A43]'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => handleSelectExtension(domain)}
                      className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-left"
                    >
                      <span
                        className={`truncate font-mono text-sm ${
                          isSelected
                            ? 'font-bold text-[#111111] dark:text-[#F5F4EF]'
                            : 'font-medium text-[#111111] dark:text-[#E5E4DE]'
                        }`}
                      >
                        {domain}
                      </span>
                    </button>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {!item ? (
                        <span className="inline-flex h-7 w-16 items-center justify-center border border-[#111111]/20 font-mono text-[11px] text-[#52524E] dark:border-[#353530]">
                          <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                        </span>
                      ) : item.availability === 'available' ? (
                        <button
                          type="button"
                          onClick={() => handleSelectExtension(domain)}
                          className="inline-flex h-7 min-w-[68px] cursor-pointer items-center justify-center border border-[#111111] bg-[#B7F52A] px-2.5 font-mono text-[11px] font-bold text-[#111111] transition-colors hover:bg-[#C6F854] dark:border-[#B7F52A]"
                        >
                          Open
                        </button>
                      ) : item.availability === 'taken' ? (
                        <a
                          href={`/domain-research?domain=${encodeURIComponent(domain)}`}
                          className="inline-flex h-7 min-w-[68px] items-center justify-center border border-[#111111]/35 bg-[#F7F6F2] px-2.5 font-mono text-[11px] font-bold text-[#111111] transition-colors hover:border-[#111111] hover:bg-[#111111] hover:text-[#B7F52A] dark:border-[#4A4A43] dark:bg-[#232320] dark:text-[#F5F4EF] dark:hover:border-[#B7F52A] dark:hover:bg-[#B7F52A] dark:hover:text-[#111111]"
                        >
                          History
                        </a>
                      ) : (
                        <button
                          type="button"
                          onClick={() => handleSelectExtension(domain)}
                          className="inline-flex h-7 min-w-[68px] cursor-pointer items-center justify-center border border-[#9A6700]/60 bg-[#FFD026]/25 px-2.5 font-mono text-[11px] font-bold text-[#7A5600] transition-colors hover:bg-[#FFD026] hover:text-[#111111] dark:border-[#F5C423]/50 dark:bg-[#F5C423]/15 dark:text-[#FCD34D] dark:hover:bg-[#F5C423] dark:hover:text-[#111111]"
                        >
                          Verify
                        </button>
                      )}

                      <button
                        type="button"
                        disabled={!item}
                        aria-pressed={isSaved}
                        aria-label={isSaved ? `Remove ${domain} from saved` : `Save ${domain}`}
                        onClick={() => item && toggleSaveDomain(item)}
                        className={`inline-flex h-7 w-7 cursor-pointer items-center justify-center border transition-colors disabled:opacity-40 ${
                          isSaved
                            ? 'border-[#111111] bg-[#B7F52A] text-[#111111] dark:border-[#B7F52A]'
                            : 'border-[#111111]/20 text-[#52524E] hover:border-[#111111] hover:text-[#111111] dark:border-[#353530] dark:text-[#9B9A92] dark:hover:border-[#B7F52A] dark:hover:text-[#F5F4EF]'
                        }`}
                      >
                        <Bookmark
                          className={`h-3.5 w-3.5 ${isSaved ? 'fill-current' : ''}`}
                          aria-hidden="true"
                        />
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )
        )}

        {/* 6. Load More Extensions Bar */}
        {hasResults && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t-2 border-[#111111]/15 pt-4 text-xs text-[#52524E] dark:border-[#353530]">
            <span className="font-mono tabular-nums">
              Showing {orderedItems.length} of {TOTAL_CURATED_TLDS} curated extensions. Type any full domain (like name.de) to check 1,200+ more.
            </span>

            {nextUnloadedGroup && (
              <button
                type="button"
                disabled={streaming || loadingGroup !== null}
                onClick={() => void loadExtensionGroup(nextUnloadedGroup.id, { keepAllView: true })}
                className="brutal-btn brutal-btn-secondary h-9 px-4 text-xs disabled:opacity-55"
              >
                {loadingGroup === nextUnloadedGroup.id ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />
                    <span>Loading {nextUnloadedGroup.label}...</span>
                  </>
                ) : (
                  <span>
                    Check +{nextUnloadedGroup.count} {nextUnloadedGroup.label} extensions
                  </span>
                )}
              </button>
            )}
          </div>
        )}

        {/* Placeholder while typing non-auto-searchable string */}
        {!hasResults && !streaming && !error && (
          <p className="text-sm text-[#52524E]">
            Press Enter or finish typing a valid domain or brand name to check 18 extensions.
          </p>
        )}
    </div>
  );
}
