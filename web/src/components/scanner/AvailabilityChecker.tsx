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
  Check,
  Copy,
  Loader2,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import { lookupKnownBrand } from '../../data/knownBrands';
import AiNamingAssistantPlaceholder from './AiNamingAssistantPlaceholder';
import { ProviderLogo, type ProviderId } from './ProviderLogos';
import ReputationReport from './ReputationReport';
import { SearchPrivacyStrip } from './toolModes';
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

type StatusFilter = 'all' | 'available' | 'taken' | 'unknown';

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

const TRUST_STRIP_PROVIDERS: ReadonlyArray<{ id: ProviderId; label: string }> = [
  { id: 'cloudflare', label: 'Cloudflare Security' },
  { id: 'adguard', label: 'AdGuard DNS' },
  { id: 'openphish', label: 'OpenPhish' },
  { id: 'phishing_army', label: 'Phishing Army' },
  { id: 'wayback', label: 'Wayback Machine' },
  { id: 'cert_transparency', label: 'Certificate Transparency' },
  { id: 'google', label: 'Google Safe Browsing' },
];

const SAVED_STORAGE_KEY = 'dc_saved_domains_v1';
const DEBOUNCE_MS = 550;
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

function formatRegistrationYear(iso: string | null): string | null {
  if (!iso) return null;
  const year = iso.slice(0, 4);
  return /^\d{4}$/.test(year) ? year : null;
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
  const [lastSearched, setLastSearched] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [groupDomains, setGroupDomains] = useState<Partial<Record<AvailabilityGroupId, string[]>>>({});
  const [loadingGroup, setLoadingGroup] = useState<AvailabilityGroupId | null>(null);
  const [copiedPrimary, setCopiedPrimary] = useState(false);
  const [preBuyByDomain, setPreBuyByDomain] = useState<Record<string, PreBuyAuditBundle>>({});
  const [preBuyLoadingDomain, setPreBuyLoadingDomain] = useState<string | null>(null);
  const [preBuyErrorByDomain, setPreBuyErrorByDomain] = useState<Record<string, string>>({});
  const preBuyTimestampRef = useRef<Record<string, number>>({});

  // Placeholder state tracking repeated taken searches for the future AI naming assistant
  const [consecutiveTakenCount, setConsecutiveTakenCount] = useState(0);
  const [recentTakenQueries, setRecentTakenQueries] = useState<string[]>([]);
  const searchRunIdRef = useRef(0);
  const countedRunIdRef = useRef(0);

  const [savedDomains, setSavedDomains] = useState<SavedDomainEntry[]>([]);

  const abortRef = useRef<AbortController | null>(null);
  const groupAbortRef = useRef<AbortController | null>(null);
  const coldStartRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const primaryCardRef = useRef<HTMLElement | null>(null);
  const skipNextDebounceRef = useRef(false);

  const hasResults = expectedDomains.length > 0;
  const isActive = hasResults || streaming;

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

  const handleClearInput = useCallback(() => {
    abortRef.current?.abort();
    groupAbortRef.current?.abort();
    setQuery('');
    setExpectedDomains([]);
    setGroupDomains({});
    setLoadingGroup(null);
    setItemsByDomain({});
    setPrimaryDomainKey(null);
    setSelectedDomain(null);
    setError(null);
    setStreaming(false);
    setStatusFilter('all');
    setPreBuyLoadingDomain(null);
    setPreBuyErrorByDomain({});
    setLastSearched('');
    inputRef.current?.focus();
  }, []);

  const handleFocusNewSearch = useCallback(() => {
    handleClearInput();
    if (typeof window !== 'undefined') {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
    requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
  }, [handleClearInput]);

  const fetchPreBuyForDomain = useCallback(
    async (domain: string, opts?: { force?: boolean }) => {
      if (!domain || preBuyLoadingDomain === domain) return;
      const existing = preBuyByDomain[domain];
      const fetchedAt = preBuyTimestampRef.current[domain] ?? 0;
      const cacheFresh = Boolean(existing) && Date.now() - fetchedAt < 15 * 60 * 1000;
      if (!opts?.force && cacheFresh) {
        return;
      }

      setPreBuyLoadingDomain(domain);
      setPreBuyErrorByDomain((prev) => {
        const next = { ...prev };
        delete next[domain];
        return next;
      });
      try {
        const res = await fetch(
          `${resolvedApiBase}/api/v1/prebuy?domain=${encodeURIComponent(domain)}`,
          { method: 'GET' }
        );
        if (!res.ok) {
          let message =
            'Could not complete the history and reputation check right now. Try again in a moment.';
          try {
            const payload = (await res.json()) as { message?: string };
            if (payload.message) message = payload.message;
          } catch {
            // keep default message
          }
          setPreBuyErrorByDomain((prev) => ({ ...prev, [domain]: message }));
          return;
        }
        const data = (await res.json()) as PreBuyAuditBundle;
        preBuyTimestampRef.current[domain] = Date.now();
        setPreBuyByDomain((prev) => ({ ...prev, [domain]: data }));
      } catch {
        setPreBuyErrorByDomain((prev) => ({
          ...prev,
          [domain]: 'Could not reach the server. Check your connection and try again.',
        }));
      } finally {
        setPreBuyLoadingDomain((prev) => (prev === domain ? null : prev));
      }
    },
    [preBuyByDomain, preBuyLoadingDomain, resolvedApiBase]
  );

  // Selecting an extension stays fast and free: deeper checks run only when clicked.
  const handleSelectExtension = useCallback((domain: string) => {
    setSelectedDomain(domain);
    requestAnimationFrame(() => {
      primaryCardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }, []);

  const runSearch = useCallback(
    async (rawInput: string) => {
      const trimmed = rawInput.trim();
      if (!trimmed) {
        setError('Enter a domain or name.');
        return;
      }

      abortRef.current?.abort();
      groupAbortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const runId = ++searchRunIdRef.current;

      setStreaming(true);
      setLoadingGroup(null);
      setError(null);
      setColdStartNotice(false);
      setLastSearched(trimmed);
      setStatusFilter('all');
      setGroupDomains({});
      setPreBuyLoadingDomain(null);
      setPreBuyErrorByDomain({});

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
        let currentPrimary: string | null = null;

        const handleEvent = (ev: AvailabilityStreamEvent) => {
          if (ev.type === 'meta') {
            currentPrimary = ev.primaryDomain;
            setExpectedDomains(ev.domains);
            setGroupDomains({ popular: ev.domains });
            setPrimaryDomainKey(ev.primaryDomain);
            setSelectedDomain(ev.primaryDomain);
            setItemsByDomain({});
          } else if (ev.type === 'availability') {
            setItemsByDomain((prev) => ({ ...prev, [ev.data.domain]: ev.data }));
            if (
              ev.data.domain === currentPrimary &&
              countedRunIdRef.current !== runId
            ) {
              countedRunIdRef.current = runId;
              if (ev.data.availability === 'taken') {
                setConsecutiveTakenCount((c) => c + 1);
                setRecentTakenQueries((prev) => {
                  const next = [ev.data.domain, ...prev.filter((d) => d !== ev.data.domain)];
                  return next.slice(0, 5);
                });
              } else if (ev.data.availability === 'available') {
                setConsecutiveTakenCount(0);
              }
            }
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
    async (group: AvailabilityGroupId) => {
      if (group === 'popular' || groupDomains[group]) return;
      const baseQuery = (lastSearched || query).trim();
      if (!baseQuery) return;

      groupAbortRef.current?.abort();
      const controller = new AbortController();
      groupAbortRef.current = controller;

      setLoadingGroup(group);
      setError(null);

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
      setLoadingGroup(null);
      setItemsByDomain({});
      setPrimaryDomainKey(null);
      setSelectedDomain(null);
      setError(null);
      setStreaming(false);
      setStatusFilter('all');
      setPreBuyLoadingDomain(null);
      setPreBuyErrorByDomain({});
      return;
    }

    if (!isAutoSearchable(trimmed)) {
      return;
    }

    const timer = setTimeout(() => {
      if (trimmed.toLowerCase() === lastSearched.toLowerCase() && expectedDomains.length > 0) {
        return;
      }
      void runSearch(trimmed);
    }, DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [query, runSearch, lastSearched, expectedDomains.length]);

  const handleSubmit = (e: SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmed = query.trim();
    if (
      trimmed &&
      trimmed.toLowerCase() === lastSearched.toLowerCase() &&
      expectedDomains.length > 0 &&
      !error
    ) {
      return;
    }
    void runSearch(query);
  };

  const orderedItems = useMemo(
    () =>
      expectedDomains
        .map((domain) => ({ domain, item: itemsByDomain[domain] ?? null }))
        .filter((entry) => entry.domain.length > 0),
    [expectedDomains, itemsByDomain]
  );

  const counts = useMemo(() => {
    let available = 0;
    let taken = 0;
    let unknown = 0;
    let resolved = 0;
    for (const entry of orderedItems) {
      if (!entry.item) continue;
      resolved++;
      if (entry.item.availability === 'available') available++;
      else if (entry.item.availability === 'taken') taken++;
      else unknown++;
    }
    return {
      total: orderedItems.length,
      resolved,
      available,
      taken,
      unknown,
    };
  }, [orderedItems]);

  const filteredItems = useMemo(() => {
    if (statusFilter === 'all') return orderedItems;
    return orderedItems.filter((e) => e.item?.availability === statusFilter);
  }, [orderedItems, statusFilter]);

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

  const primaryResolved = Boolean(primaryEntry?.item);
  const extensionsLoading = streaming && primaryResolved;

  const otherAvailableCount = useMemo(() => {
    if (!primaryEntry) return 0;
    return orderedItems.filter(
      (e) => e.domain !== primaryEntry.domain && e.item?.availability === 'available'
    ).length;
  }, [orderedItems, primaryEntry]);

  const baseName = useMemo(() => {
    const src = primaryDomainKey ?? lastSearched;
    const idx = src.indexOf('.');
    return idx > 0 ? src.slice(0, idx) : src;
  }, [primaryDomainKey, lastSearched]);

  /* =========================================================================
     UNIFIED PERSISTENT INPUT TREE (Prevents unmount/focus loss on keystrokes)
     ========================================================================= */
  return (
    <div
      ref={rootRef}
      className={isActive ? 'mx-auto w-full max-w-4xl space-y-6' : 'mx-auto w-full max-w-2xl'}
    >
      {/* Persistent Search Form (never unmounts between idle and active states) */}
      <div className={isActive ? undefined : 'dc-command-box'}>
        <form onSubmit={handleSubmit} noValidate>
          <label htmlFor="domain-availability-input" className="sr-only">
            Search a domain name
          </label>
          <div
            className={`flex items-stretch border-2 border-[#111111] bg-white dark:border-[#353530] dark:bg-[#1A1A18] dark:focus-within:border-[#B7F52A] ${
              isActive
                ? 'flex-row'
                : 'flex-col shadow-[4px_4px_0px_#111111] sm:flex-row dark:shadow-[4px_4px_0px_#000000]'
            }`}
          >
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
                placeholder="Search a domain name"
                spellCheck={false}
                autoComplete="off"
                autoFocus
                className={`w-full border-0 bg-transparent pl-10 pr-16 font-mono text-[#111111] placeholder:text-[#52524E]/75 focus:outline-none dark:text-[#F5F4EF] dark:placeholder:text-[#7D7C74] ${
                  isActive ? 'h-12 text-sm sm:text-base' : 'h-14 text-base sm:text-lg'
                }`}
              />
              <div className="absolute right-2.5 top-1/2 flex -translate-y-1/2 items-center gap-1">
                {streaming && !primaryResolved && (
                  <Loader2
                    className="h-4 w-4 animate-spin text-[#52524E]"
                    aria-label="Checking domain availability"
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
              className={`inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 bg-[#B7F52A] font-display font-bold text-[#111111] transition-colors hover:bg-[#C6F854] dark:border-[#B7F52A] ${
                isActive
                  ? 'h-12 border-l-2 border-[#111111] px-5 text-sm'
                  : 'h-14 border-t-2 border-[#111111] px-6 text-sm sm:border-t-0 sm:border-l-2 sm:text-base'
              }`}
            >
              {isActive ? (
                <span>Check</span>
              ) : (
                <>
                  <span>Check domain</span>
                  <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
                </>
              )}
            </button>
          </div>
        </form>
      </div>

      {/* Idle Privacy Strip & 2-Step Hint */}
      {!isActive && (
        <>
          <SearchPrivacyStrip />
          <p className="mt-5 text-center font-mono text-xs text-[#52524E] dark:text-[#9B9A92]">
            1. Check availability instantly &nbsp;&rarr;&nbsp; 2. Inspect history &amp; reputation before you buy
          </p>
        </>
      )}

      {/* Cold-Start Transparency Notice */}
      {coldStartNotice && (
        <div
          className={`flex items-center gap-2 border-2 border-[#111111] bg-[#FFD026] px-4 py-2.5 text-xs font-bold text-[#111111] dark:border-[#F5C423] ${
            isActive ? '' : 'mt-4'
          }`}
        >
          <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
          <span>Waking up server. First check can take 30 to 50 seconds.</span>
        </div>
      )}

      {/* Error Banner */}
      {error && !streaming && (
        <div
          role="alert"
          className={`flex flex-col gap-3 border-2 border-[#111111] border-l-[6px] border-l-[#C81E1E] bg-white p-4 sm:flex-row sm:items-center sm:justify-between dark:border-[#353530] dark:border-l-[#DC2626] dark:bg-[#1A1A18] ${
            isActive ? '' : 'mt-4'
          }`}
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

      {/* Initial Loading Card (before first stream event arrives) */}
      {streaming && !primaryEntry && (
        <div className="brutal-card flex items-center gap-3 p-5 text-sm font-medium text-[#111111] dark:text-[#F5F4EF]">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
          <span>Checking availability for {lastSearched}...</span>
        </div>
      )}

      {/* 2. Primary Domain Result Card */}
      {primaryEntry && (() => {
        const item = primaryEntry.item;
        const primaryState = item?.availability ?? null;
        const primaryBrand = primaryState === 'taken' ? lookupKnownBrand(primaryEntry.domain) : null;
        const prebuy = preBuyByDomain[primaryEntry.domain];
        const isPreBuyLoading = preBuyLoadingDomain === primaryEntry.domain;
        const preBuyError = preBuyErrorByDomain[primaryEntry.domain];
        const registeredYear = formatRegistrationYear(item?.createdAt ?? null);
        const regMetaParts: string[] = [];
        if (item?.registrar) regMetaParts.push(`Registered at ${item.registrar}`);
        if (registeredYear) regMetaParts.push(`Since ${registeredYear}`);

        return (
          <section
            ref={primaryCardRef}
            aria-label={`Result for ${primaryEntry.domain}`}
            className={`brutal-card scroll-mt-24 p-5 sm:p-6 ${
              primaryState === 'available'
                ? 'border-l-[6px] border-l-[#2A7A00] dark:border-l-[#B7F52A]'
                : primaryState === 'taken'
                  ? 'border-l-[6px] border-l-[#C81E1E] dark:border-l-[#DC2626]'
                  : 'border-l-[6px] border-l-[#C98A00] dark:border-l-[#F5C423]'
            }`}
          >
            {/* Header Row: Status Badge + Domain Name + Save/Copy */}
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
              <div className="min-w-0 space-y-2">
                <div>
                  {item ? (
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
                        ? 'AVAILABLE'
                        : primaryState === 'taken'
                          ? 'TAKEN'
                          : 'VERIFY AT REGISTRAR'}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 font-mono text-xs text-[#52524E]">
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      <span>Checking availability...</span>
                    </span>
                  )}
                </div>

                <h2
                  className={`break-all font-mono text-2xl font-bold leading-tight tracking-tight sm:text-4xl ${primaryDomainColorClass(
                    primaryState
                  )}`}
                >
                  {primaryEntry.domain}
                </h2>
              </div>

              <div className="flex shrink-0 items-center gap-2">
                {item && (
                  <button
                    type="button"
                    aria-pressed={savedSet.has(item.domain)}
                    onClick={() => toggleSaveDomain(item)}
                    className={`brutal-btn h-10 px-3.5 text-xs ${
                      savedSet.has(item.domain) ? 'brutal-btn-primary' : 'brutal-btn-secondary'
                    }`}
                  >
                    <Bookmark
                      className={`h-3.5 w-3.5 shrink-0 ${
                        savedSet.has(item.domain) ? 'fill-current' : ''
                      }`}
                      aria-hidden="true"
                    />
                    <span>{savedSet.has(item.domain) ? 'Saved' : 'Save'}</span>
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => void handleCopyPrimary(primaryEntry.domain)}
                  className="brutal-btn brutal-btn-secondary h-10 px-3.5 text-xs"
                >
                  {copiedPrimary ? (
                    <>
                      <Check
                        className="h-3.5 w-3.5 shrink-0 text-[#2A7A00] dark:text-[#B7F52A]"
                        aria-hidden="true"
                      />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* AVAILABLE: Natural next step to check history & reputation */}
            {item && primaryState === 'available' && (
              <div className="mt-4 space-y-4">
                <p className="text-sm text-[#2A2A28] dark:text-[#D6D5CE]">
                  This domain is available to register.
                </p>

                {!prebuy && !isPreBuyLoading && (
                  <div className="border-2 border-[#111111] bg-[#F7F6F2] p-4 sm:p-5 dark:border-[#353530] dark:bg-[#232320]">
                    <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                      <div className="space-y-1">
                        <h3 className="font-display text-base font-bold text-[#111111] dark:text-[#F5F4EF]">
                          Found a name you like? Check its history and reputation before you buy.
                        </h3>
                        <p className="text-xs leading-relaxed text-[#2A2A28] dark:text-[#D6D5CE]">
                          Check for past spam, malware or phishing blacklists, and archived websites before you pay.
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => void fetchPreBuyForDomain(primaryEntry.domain)}
                        className="brutal-btn brutal-btn-primary h-11 shrink-0 px-5 text-sm"
                      >
                        <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span>Check history &amp; reputation</span>
                      </button>
                    </div>

                    <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-2 border-t border-[#111111]/12 pt-3 dark:border-white/10">
                      <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E] dark:text-[#9B9A92]">
                        Checks across
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        {TRUST_STRIP_PROVIDERS.map((p) => (
                          <span
                            key={p.id}
                            title={p.label}
                            className="inline-flex h-6 w-6 items-center justify-center border border-[#111111]/15 bg-white dark:border-[#353530] dark:bg-[#141412]"
                          >
                            <ProviderLogo provider={p.id} className="h-4 w-4" />
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* TAKEN: Blunt message + Try another name */}
            {item && primaryState === 'taken' && (
              <div className="mt-4 space-y-4">
                <div className="space-y-1">
                  <p className="text-sm font-medium text-[#111111] dark:text-[#F5F4EF]">
                    {primaryBrand
                      ? `${primaryEntry.domain} is taken (belongs to ${primaryBrand.brand}). Try another name.`
                      : `${primaryEntry.domain} is already taken. Try another name.`}
                  </p>
                  {regMetaParts.length > 0 && (
                    <p className="font-mono text-xs text-[#52524E] dark:text-[#9B9A92]">
                      {regMetaParts.join(' · ')}
                    </p>
                  )}
                  {otherAvailableCount > 0 && (
                    <p className="text-xs text-[#2A2A28] dark:text-[#D6D5CE]">
                      {otherAvailableCount}{' '}
                      {otherAvailableCount === 1
                        ? 'other extension is available below.'
                        : 'other extensions are available below.'}
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={handleFocusNewSearch}
                    className="brutal-btn brutal-btn-primary h-10 px-4 text-xs sm:text-sm"
                  >
                    <Search className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Try another name</span>
                  </button>

                  {!prebuy && !isPreBuyLoading && (
                    <button
                      type="button"
                      onClick={() => void fetchPreBuyForDomain(primaryEntry.domain)}
                      className="brutal-btn brutal-btn-secondary h-10 px-4 text-xs"
                    >
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>Check history &amp; reputation anyway</span>
                    </button>
                  )}
                </div>
              </div>
            )}

            {/* UNKNOWN: Verify at registrar */}
            {item && primaryState === 'unknown' && (
              <div className="mt-4 space-y-4">
                <p className="text-sm text-[#2A2A28] dark:text-[#D6D5CE]">
                  We could not confirm whether {primaryEntry.domain} is available. Check directly at a registrar before making plans.
                </p>
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={handleFocusNewSearch}
                    className="brutal-btn brutal-btn-primary h-10 px-4 text-xs sm:text-sm"
                  >
                    <Search className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Try another name</span>
                  </button>
                  {!prebuy && !isPreBuyLoading && (
                    <button
                      type="button"
                      onClick={() => void fetchPreBuyForDomain(primaryEntry.domain)}
                      className="brutal-btn brutal-btn-secondary h-10 px-4 text-xs"
                    >
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>Check history &amp; reputation</span>
                    </button>
                  )}
                </div>
              </div>
            )}

            {/* Inline Reputation Loading State */}
            {isPreBuyLoading && (
              <div className="mt-5 flex items-center gap-2.5 border-t-2 border-[#111111]/15 pt-5 text-sm font-medium text-[#111111] dark:border-[#353530] dark:text-[#F5F4EF]">
                <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
                <span>
                  Checking blacklists, spam history, and past websites for {primaryEntry.domain}...
                </span>
              </div>
            )}

            {/* Inline Reputation Error State */}
            {preBuyError && !isPreBuyLoading && (
              <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t-2 border-[#111111]/15 pt-4 text-xs text-[#C81E1E] dark:border-[#353530] dark:text-[#FCA5A5]">
                <span>{preBuyError}</span>
                <button
                  type="button"
                  onClick={() => void fetchPreBuyForDomain(primaryEntry.domain, { force: true })}
                  className="brutal-btn brutal-btn-secondary h-8 px-3 text-[11px]"
                >
                  Try again
                </button>
              </div>
            )}

            {/* Plain-Language Reputation Report */}
            {prebuy && !isPreBuyLoading && (
              <ReputationReport
                domain={primaryEntry.domain}
                bundle={prebuy}
                safetyFallback={item?.safety}
                googleSearchUrl={item?.googleSearchUrl}
                rechecking={isPreBuyLoading}
                onRecheck={() => void fetchPreBuyForDomain(primaryEntry.domain, { force: true })}
              />
            )}
          </section>
        );
      })()}

      {/* Placeholder slot for future AI naming assistant (renders null while disabled) */}
      <AiNamingAssistantPlaceholder
        consecutiveTakenCount={consecutiveTakenCount}
        recentTakenQueries={recentTakenQueries}
        onSelectSuggestion={(name) => {
          setQuery(name);
          void runSearch(name);
        }}
      />

      {/* 3. Simplified Other Extensions Section (Revealed AFTER primary domain resolves) */}
      {hasResults && primaryResolved && (
        <section aria-label="Other extensions" className="space-y-3">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="font-display text-lg font-bold text-[#111111] dark:text-[#F5F4EF]">
                {baseName ? `Extensions for ${baseName}` : 'Other extensions'}
              </h2>
              <p className="font-mono text-xs text-[#52524E] dark:text-[#9B9A92]">
                {extensionsLoading || loadingGroup
                  ? `Checking other extensions (${counts.resolved}/${counts.total})...`
                  : counts.unknown > 0
                    ? `${counts.available} available · ${counts.taken} taken · ${counts.unknown} unverified`
                    : `${counts.available} available · ${counts.taken} taken`}
              </p>
            </div>

            <div
              className="flex flex-wrap items-center gap-1.5"
              role="group"
              aria-label="Filter extensions by status"
            >
              <button
                type="button"
                aria-pressed={statusFilter === 'all'}
                onClick={() => setStatusFilter('all')}
                className={`inline-flex cursor-pointer items-center gap-1 border-2 px-2.5 py-1 font-mono text-[11px] font-bold transition-colors ${
                  statusFilter === 'all'
                    ? 'border-[#111111] bg-[#111111] text-[#B7F52A] dark:border-[#B7F52A] dark:bg-[#B7F52A] dark:text-[#111111]'
                    : 'border-[#111111]/20 bg-white text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#D6D5CE]'
                }`}
              >
                <span>All</span>
                <span className="tabular-nums">({counts.total})</span>
              </button>

              <button
                type="button"
                aria-pressed={statusFilter === 'available'}
                onClick={() => setStatusFilter('available')}
                className={`inline-flex cursor-pointer items-center gap-1 border-2 px-2.5 py-1 font-mono text-[11px] font-bold transition-colors ${
                  statusFilter === 'available'
                    ? 'border-[#111111] bg-[#B7F52A] text-[#111111] dark:border-[#B7F52A]'
                    : 'border-[#111111]/20 bg-white text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#D6D5CE]'
                }`}
              >
                <span>Available</span>
                <span className="tabular-nums">({counts.available})</span>
              </button>

              <button
                type="button"
                aria-pressed={statusFilter === 'taken'}
                onClick={() => setStatusFilter('taken')}
                className={`inline-flex cursor-pointer items-center gap-1 border-2 px-2.5 py-1 font-mono text-[11px] font-bold transition-colors ${
                  statusFilter === 'taken'
                    ? 'border-[#C81E1E] bg-[#C81E1E] text-white dark:border-[#DC2626] dark:bg-[#DC2626]'
                    : 'border-[#111111]/20 bg-white text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#D6D5CE]'
                }`}
              >
                <span>Taken</span>
                <span className="tabular-nums">({counts.taken})</span>
              </button>

              {counts.unknown > 0 && (
                <button
                  type="button"
                  aria-pressed={statusFilter === 'unknown'}
                  onClick={() => setStatusFilter('unknown')}
                  className={`inline-flex cursor-pointer items-center gap-1 border-2 px-2.5 py-1 font-mono text-[11px] font-bold transition-colors ${
                    statusFilter === 'unknown'
                      ? 'border-[#111111] bg-[#FFD026] text-[#111111] dark:border-[#F5C423] dark:bg-[#F5C423]'
                      : 'border-[#111111]/20 bg-white text-[#2A2A28] hover:border-[#111111] dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#D6D5CE]'
                  }`}
                >
                  <span>Unverified</span>
                  <span className="tabular-nums">({counts.unknown})</span>
                </button>
              )}
            </div>
          </div>

          {filteredItems.length === 0 ? (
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
                        <span className="inline-flex h-7 w-20 items-center justify-center border border-[#111111]/20 font-mono text-[11px] text-[#52524E] dark:border-[#353530]">
                          <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                        </span>
                      ) : item.availability === 'available' ? (
                        <button
                          type="button"
                          onClick={() => handleSelectExtension(domain)}
                          className="inline-flex h-7 min-w-[78px] cursor-pointer items-center justify-center border border-[#111111] bg-[#B7F52A] px-2.5 font-mono text-[11px] font-bold text-[#111111] transition-colors hover:bg-[#C6F854] dark:border-[#B7F52A]"
                        >
                          Available
                        </button>
                      ) : item.availability === 'taken' ? (
                        <button
                          type="button"
                          onClick={() => handleSelectExtension(domain)}
                          className="inline-flex h-7 min-w-[78px] cursor-pointer items-center justify-center border border-[#111111]/25 bg-[#F7F6F2] px-2.5 font-mono text-[11px] font-semibold text-[#52524E] transition-colors hover:border-[#111111] hover:text-[#111111] dark:border-[#4A4A43] dark:bg-[#232320] dark:text-[#9B9A92] dark:hover:text-[#F5F4EF]"
                        >
                          Taken
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => handleSelectExtension(domain)}
                          className="inline-flex h-7 min-w-[78px] cursor-pointer items-center justify-center border border-[#9A6700]/60 bg-[#FFD026]/25 px-2.5 font-mono text-[11px] font-bold text-[#7A5600] transition-colors hover:bg-[#FFD026] hover:text-[#111111] dark:border-[#F5C423]/50 dark:bg-[#F5C423]/15 dark:text-[#FCD34D] dark:hover:bg-[#F5C423] dark:hover:text-[#111111]"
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
          )}

          {nextUnloadedGroup && (
            <div className="flex justify-center pt-2">
              <button
                type="button"
                disabled={streaming || loadingGroup !== null}
                onClick={() => void loadExtensionGroup(nextUnloadedGroup.id)}
                className="brutal-btn brutal-btn-secondary h-9 px-4 text-xs disabled:opacity-55"
              >
                {loadingGroup === nextUnloadedGroup.id ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />
                    <span>Checking {nextUnloadedGroup.label}...</span>
                  </>
                ) : (
                  <span>
                    Check more extensions (+{nextUnloadedGroup.count} {nextUnloadedGroup.label})
                  </span>
                )}
              </button>
            </div>
          )}
        </section>
      )}

    </div>
  );
}
