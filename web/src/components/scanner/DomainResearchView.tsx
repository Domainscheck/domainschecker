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
  Gauge,
  Globe,
  History,
  Layers,
  Loader2,
  Monitor,
  RefreshCw,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import { lookupKnownBrand } from '../../data/knownBrands';
import type { AvailabilityState, SavedDomainEntry, VerificationSource } from '../../types/availability';
import type { AlternativeDomainItem, DomainResearchResult } from '../../types/research';
import { SearchPrivacyStrip, ToolModePills, ToolModeStrip } from './toolModes';

interface DomainResearchViewProps {
  apiBaseUrl?: string;
}

type PreviewMode = 'default' | 'google' | 'x';

const SAVED_STORAGE_KEY = 'dc_saved_domains_v1';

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

function primaryDomainColorClass(state: AvailabilityState): string {
  if (state === 'available') return 'text-[#2A7A00] dark:text-[#B7F52A]';
  if (state === 'taken') return 'text-[#C81E1E] dark:text-[#F85149]';
  return 'text-[#9A6700] dark:text-[#F5C423]';
}

function statusDotClass(state: AvailabilityState): string {
  if (state === 'available') return 'bg-[#2A7A00] dark:bg-[#B7F52A]';
  if (state === 'taken') return 'bg-[#C81E1E] dark:bg-[#F85149]';
  return 'bg-[#C98A00] dark:bg-[#F5C423]';
}

function formatDateLabel(iso: string | null): string {
  if (!iso) return 'Not shared';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  } catch {
    return iso.slice(0, 10);
  }
}

function shortHistoryLabel(data: DomainResearchResult): string {
  if (data.history.status === 'found') {
    if (data.history.firstYear && data.history.lastYear) {
      return data.history.firstYear === data.history.lastYear
        ? `Archived ${data.history.firstYear}`
        : `${data.history.firstYear} to ${data.history.lastYear}`;
    }
    return 'Past site found';
  }
  if (data.history.status === 'none') return 'No past snapshots';
  return 'Snapshots timed out';
}

function scoreBarColor(val: number): string {
  if (val >= 80) return 'bg-[#2A7A00] dark:bg-[#B7F52A]';
  if (val >= 60) return 'bg-[#C98A00] dark:bg-[#F5C423]';
  return 'bg-[#C81E1E] dark:bg-[#F85149]';
}

function scoreBadgeClass(label: DomainResearchResult['nameScore']['label']): string {
  if (label === 'Strong') return 'status-PASS';
  if (label === 'Good') return 'status-PASS';
  if (label === 'Fair') return 'status-WARN';
  return 'status-FAIL';
}

export default function DomainResearchView({ apiBaseUrl }: DomainResearchViewProps) {
  const rawApiBase = apiBaseUrl ?? (import.meta.env.PUBLIC_API_URL as string | undefined);
  const resolvedApiBase = (
    rawApiBase !== undefined ? rawApiBase : import.meta.env.DEV ? 'http://localhost:8787' : ''
  ).replace(/\/+$/, '');

  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [coldStartNotice, setColdStartNotice] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DomainResearchResult | null>(null);
  const [lastSearched, setLastSearched] = useState('');
  const [previewMode, setPreviewMode] = useState<PreviewMode>('default');
  const [imgFailed, setImgFailed] = useState(false);
  const [faviconFailed, setFaviconFailed] = useState(false);
  const [copiedDomain, setCopiedDomain] = useState(false);
  const [ownershipChoice, setOwnershipChoice] = useState<'owner' | 'buyer' | null>(null);

  const [savedDomains, setSavedDomains] = useState<SavedDomainEntry[]>([]);

  const abortRef = useRef<AbortController | null>(null);
  const coldStartRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const alternativesSectionRef = useRef<HTMLDivElement | null>(null);

  const isActive = loading || Boolean(result) || Boolean(error);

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
      if (coldStartRef.current) clearTimeout(coldStartRef.current);
    };
  }, []);

  const savedSet = useMemo(
    () => new Set(savedDomains.map((s) => s.domain)),
    [savedDomains]
  );

  const toggleSaveEntry = useCallback(
    (entry: {
      domain: string;
      availability: AvailabilityState;
      verificationSource: VerificationSource;
      registrar: string | null;
      historyNote: string;
    }) => {
      setSavedDomains((prev) => {
        const exists = prev.some((s) => s.domain === entry.domain);
        const next = exists
          ? prev.filter((s) => s.domain !== entry.domain)
          : [
              {
                ...entry,
                savedAt: new Date().toISOString(),
              },
              ...prev,
            ];
        writeSavedDomains(next);
        return next;
      });
    },
    []
  );

  const handleCopyDomain = useCallback(async (domain: string) => {
    try {
      await navigator.clipboard.writeText(domain);
      setCopiedDomain(true);
      setTimeout(() => setCopiedDomain(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  }, []);

  const runResearch = useCallback(
    async (rawInput: string, opts?: { updateUrl?: boolean }) => {
      const trimmed = rawInput.trim();
      if (!trimmed) {
        setError('Enter a domain name like example.com or a brand name.');
        return;
      }

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setLoading(true);
      setError(null);
      setColdStartNotice(false);
      setLastSearched(trimmed);
      setImgFailed(false);
      setFaviconFailed(false);
      setPreviewMode('default');
      setOwnershipChoice(null);

      if (coldStartRef.current) clearTimeout(coldStartRef.current);
      coldStartRef.current = setTimeout(() => {
        setColdStartNotice(true);
      }, 3_000);

      try {
        const res = await fetch(
          `${resolvedApiBase}/api/v1/research?domain=${encodeURIComponent(trimmed)}`,
          { method: 'GET', signal: controller.signal }
        );

        if (coldStartRef.current) {
          clearTimeout(coldStartRef.current);
          coldStartRef.current = null;
        }
        setColdStartNotice(false);

        if (!res.ok) {
          let message = 'Could not research that domain right now. Please try again.';
          try {
            const payload = (await res.json()) as { message?: string };
            if (payload.message) message = payload.message;
          } catch {
            // keep default message
          }
          setError(message);
          setResult(null);
          return;
        }

        const data = (await res.json()) as DomainResearchResult;
        setResult(data);
        setQuery(data.domain);
        if (opts?.updateUrl !== false && typeof window !== 'undefined') {
          const url = new URL(window.location.href);
          url.search = '';
          url.searchParams.set('domain', data.domain);
          window.history.replaceState(null, '', url.toString());
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setError('Could not reach the server. Check your connection and try again.');
        setResult(null);
      } finally {
        if (coldStartRef.current) {
          clearTimeout(coldStartRef.current);
          coldStartRef.current = null;
        }
        setColdStartNotice(false);
        setLoading(false);
      }
    },
    [resolvedApiBase]
  );

  // Auto-run when arriving via ?domain= or ?query=
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    const preset = params.get('domain') ?? params.get('query');
    if (preset && preset.trim()) {
      setQuery(preset.trim());
      void runResearch(preset.trim(), { updateUrl: false });
    }
  }, [runResearch]);

  const handleSubmit = (e: SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    void runResearch(query);
  };

  const handleClear = () => {
    abortRef.current?.abort();
    setQuery('');
    setResult(null);
    setError(null);
    setLoading(false);
    setOwnershipChoice(null);
    if (typeof window !== 'undefined' && window.location.search) {
      window.history.replaceState(null, '', window.location.pathname);
    }
    inputRef.current?.focus();
  };

  const handleInspectAlternative = useCallback(
    (domain: string) => {
      setQuery(domain);
      void runResearch(domain);
      if (typeof window !== 'undefined') {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }
    },
    [runResearch]
  );

  /* =========================================================================
     STATE A: IDLE (Top folder-tab strip + framed Neo-Brutalist input bar)
     ========================================================================= */
  if (!isActive) {
    return (
      <div ref={rootRef} className="mx-auto w-full max-w-3xl">
        <div className="dc-command-box">
          <ToolModePills activeMode="research" currentDomain={query.trim()} />
          <form onSubmit={handleSubmit} noValidate>
            <label htmlFor="domain-research-input" className="sr-only">
              Enter a domain name
            </label>
            <div className="flex flex-col border-2 border-[#111111] bg-white shadow-[4px_4px_0px_#111111] sm:flex-row dark:border-[#353530] dark:bg-[#1A1A18] dark:shadow-[4px_4px_0px_#000000] dark:focus-within:border-[#B7F52A]">
              <div className="relative min-w-0 flex-1">
                <input
                  ref={inputRef}
                  id="domain-research-input"
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Enter a domain name"
                  spellCheck={false}
                  autoComplete="off"
                  autoFocus
                  className="h-14 w-full border-0 bg-transparent px-4 pr-10 font-mono text-base text-[#111111] placeholder:text-[#52524E]/75 focus:outline-none sm:text-lg dark:text-[#F5F4EF] dark:placeholder:text-[#7D7C74]"
                />
                {query.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClear}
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
                <span>Inspect domain</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>
            </div>
          </form>
        </div>

        <SearchPrivacyStrip />
      </div>
    );
  }

  /* =========================================================================
     STATE B: ACTIVE RESEARCH VIEW (Original 2-Zone Neo-Brutalist Sheet)
     ========================================================================= */
  const currentYear = new Date().getFullYear();
  const regYear = result?.registration.createdAt
    ? Number.parseInt(result.registration.createdAt.slice(0, 4), 10)
    : null;
  const archiveYear = result?.history.firstYear ?? null;
  const earliestYear =
    regYear && archiveYear ? Math.min(regYear, archiveYear) : regYear ?? archiveYear ?? null;
  const timelineStart = earliestYear ? Math.min(earliestYear, currentYear - 1) : 2016;
  const timelineSpan = Math.max(1, currentYear - timelineStart);
  const regStartPct = earliestYear
    ? Math.max(0, Math.min(100, ((earliestYear - timelineStart) / timelineSpan) * 100))
    : 0;

  return (
    <div ref={rootRef} className="w-full space-y-5">
      {/* 1. Hardware Rail Switcher */}
      <ToolModeStrip activeMode="research" currentDomain={result?.domain ?? query.trim()} />

      {/* 2. Framed Query Bar */}
      <div className="flex flex-wrap items-center gap-3">
        <form onSubmit={handleSubmit} noValidate className="flex min-w-0 flex-1 max-w-2xl items-stretch">
          <label htmlFor="domain-research-input" className="sr-only">
            Enter a domain name
          </label>
          <div className="relative min-w-0 flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#52524E]"
              aria-hidden="true"
            />
            <input
              ref={inputRef}
              id="domain-research-input"
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Enter a domain name"
              spellCheck={false}
              autoComplete="off"
              className="h-11 w-full border-2 border-[#111111] bg-white pl-10 pr-9 font-mono text-sm text-[#111111] placeholder:text-[#52524E]/75 focus:outline-none sm:text-base dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#F5F4EF] dark:focus:border-[#B7F52A]"
            />
            {query.length > 0 && (
              <button
                type="button"
                onClick={handleClear}
                aria-label="Clear search"
                className="absolute right-2.5 top-1/2 flex h-7 w-7 -translate-y-1/2 cursor-pointer items-center justify-center text-[#52524E] hover:text-[#111111] dark:hover:text-[#F5F4EF]"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            )}
          </div>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex h-11 shrink-0 cursor-pointer items-center gap-1.5 border-2 border-l-0 border-[#111111] bg-[#B7F52A] px-4 font-display text-xs font-bold text-[#111111] hover:bg-[#C6F854] sm:text-sm disabled:opacity-55 dark:border-[#B7F52A]"
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>Inspecting</span>
              </>
            ) : (
              <span>Inspect</span>
            )}
          </button>
        </form>
      </div>

      {/* Cold-start Banner */}
      {coldStartNotice && (
        <div className="flex items-center gap-2 border-2 border-[#111111] bg-[#FFD026] px-4 py-2.5 text-xs font-bold text-[#111111]">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
          <span>Waking up server. First research check can take 30 to 50 seconds.</span>
        </div>
      )}

      {/* Loading State */}
      {loading && (
        <div className="brutal-card flex items-center gap-3 p-6">
          <Loader2 className="h-5 w-5 shrink-0 animate-spin text-[#111111] dark:text-[#B7F52A]" aria-hidden="true" />
          <div>
            <div className="font-display text-lg font-bold text-[#111111]">
              Loading research for {lastSearched}...
            </div>
            <p className="text-xs text-[#52524E]">
              Checking live website preview, ownership dates, past snapshots, DNS, similar names, and other extensions.
            </p>
          </div>
        </div>
      )}

        {/* Error Banner */}
        {error && !loading && (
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
                <div className="font-semibold">Could not complete inspection</div>
                <p className="mt-0.5 text-xs text-[#2A2A28] sm:text-sm">{error}</p>
              </div>
            </div>
            {lastSearched && (
              <button
                type="button"
                onClick={() => void runResearch(lastSearched)}
                className="brutal-btn brutal-btn-secondary min-h-[38px] shrink-0 px-3.5 text-xs"
              >
                <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Try again</span>
              </button>
            )}
          </div>
        )}

        {/* Research Summary Layout */}
        {result && !loading && (() => {
          const knownBrand = result.availability !== 'available' ? lookupKnownBrand(result.domain) : null;
          const scrollToAlternatives = () => {
            requestAnimationFrame(() => {
              alternativesSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
            });
          };

          return (
          <div className="results-reveal-enter space-y-5">
            {/* Top Research Header Card */}
            <section
              aria-label={`Research summary for ${result.domain}`}
              className={`brutal-card p-5 sm:p-6 ${
                result.availability === 'available'
                  ? 'border-l-[6px] border-l-[#2A7A00] dark:border-l-[#B7F52A]'
                  : result.availability === 'taken'
                    ? knownBrand
                      ? 'border-l-[6px] border-l-[#111111] dark:border-l-[#B7F52A]'
                      : 'border-l-[6px] border-l-[#C81E1E] dark:border-l-[#DC2626]'
                    : 'border-l-[6px] border-l-[#C98A00] dark:border-l-[#F5C423]'
              }`}
            >
              <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                <div className="min-w-0 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`brutal-badge ${
                        result.availability === 'available'
                          ? 'status-PASS'
                          : result.availability === 'taken'
                            ? 'status-FAIL'
                            : 'status-WARN'
                      }`}
                    >
                      {result.availability === 'available'
                        ? 'OPEN'
                        : result.availability === 'taken'
                          ? 'REGISTERED'
                          : 'UNCONFIRMED'}
                    </span>
                    {knownBrand && (
                      <span className="brutal-badge gap-1 border-[#111111] bg-[#111111] text-[#F7F6F2] dark:border-[#4A4A43] dark:bg-[#232320] dark:text-[#F5F4EF]">
                        <Building2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                        <span>ESTABLISHED BRAND</span>
                      </span>
                    )}
                    <span className={`brutal-badge ${scoreBadgeClass(result.nameScore.label)}`}>
                      SCORE {result.nameScore.overall}/100 · {result.nameScore.label}
                    </span>
                  </div>

                  <h2
                    className={`break-all font-mono text-2xl font-bold leading-tight tracking-tight sm:text-4xl ${primaryDomainColorClass(
                      result.availability
                    )}`}
                  >
                    {result.domain}
                  </h2>

                  <p className="text-xs leading-relaxed text-[#2A2A28] sm:text-sm dark:text-[#D6D5CE]">
                    {knownBrand ? (
                      <>
                        <strong className="font-semibold text-[#111111] dark:text-[#F5F4EF]">
                          {result.domain} belongs to {knownBrand.brand} ({knownBrand.category}).
                        </strong>{' '}
                        Showing public website preview, registration details, and similar available
                        names.
                      </>
                    ) : (
                      result.availabilityReason
                    )}
                  </p>
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  <button
                    type="button"
                    aria-pressed={savedSet.has(result.domain)}
                    onClick={() =>
                      toggleSaveEntry({
                        domain: result.domain,
                        availability: result.availability,
                        verificationSource: result.verificationSource,
                        registrar: result.registration.registrar,
                        historyNote: shortHistoryLabel(result),
                      })
                    }
                    className={`brutal-btn h-10 px-3.5 text-xs ${
                      savedSet.has(result.domain) ? 'brutal-btn-primary' : 'brutal-btn-secondary'
                    }`}
                  >
                    <Bookmark
                      className={`h-3.5 w-3.5 shrink-0 ${savedSet.has(result.domain) ? 'fill-current' : ''}`}
                      aria-hidden="true"
                    />
                    <span>{savedSet.has(result.domain) ? 'Saved' : 'Save'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleCopyDomain(result.domain)}
                    className="brutal-btn brutal-btn-secondary h-10 px-3.5 text-xs"
                  >
                    {copiedDomain ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-[#2A7A00] dark:text-[#B7F52A]" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                  <a
                    href={result.history.waybackUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="brutal-btn brutal-btn-secondary h-10 px-3.5 text-xs"
                  >
                    <History className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Past Snapshots</span>
                  </a>
                  <a
                    href={result.googleSearchUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="brutal-btn brutal-btn-secondary h-10 px-3.5 text-xs"
                  >
                    <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Google Index</span>
                  </a>
                </div>
              </div>

              {/* Context-aware ownership & next-step strip for registered domains */}
              {result.availability === 'taken' && (
                <div className="mt-4 flex flex-col gap-3 border-t-2 border-[#111111]/12 pt-4 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between dark:border-[#353530]">
                  {knownBrand ? (
                    <>
                      <span className="text-xs text-[#2A2A28] sm:text-sm dark:text-[#D6D5CE]">
                        This is an established brand and isn&apos;t available to register. Technical
                        checks are collapsed below.
                      </span>
                      <div className="flex flex-wrap items-center gap-3">
                        <button
                          type="button"
                          onClick={scrollToAlternatives}
                          className="brutal-btn brutal-btn-primary h-9 px-3.5 text-xs"
                        >
                          <span>View similar names</span>
                        </button>
                        <a
                          href={`/domain-health-checker?domain=${encodeURIComponent(result.domain)}&inspect=1`}
                          className="font-mono text-xs font-semibold text-[#52524E] underline underline-offset-4 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#B7F52A]"
                        >
                          View public DNS &amp; SSL &rarr;
                        </a>
                      </div>
                    </>
                  ) : ownershipChoice === null ? (
                    <>
                      <span className="text-xs font-bold text-[#111111] sm:text-sm dark:text-[#F5F4EF]">
                        Sorry, {result.domain} is already registered. Is this your domain?
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setOwnershipChoice('owner')}
                          className="brutal-btn brutal-btn-primary h-9 px-3.5 text-xs"
                        >
                          <span>Yes, this is my domain</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setOwnershipChoice('buyer');
                            scrollToAlternatives();
                          }}
                          className="brutal-btn brutal-btn-secondary h-9 px-3.5 text-xs"
                        >
                          <span>No, show similar names</span>
                        </button>
                      </div>
                    </>
                  ) : ownershipChoice === 'owner' ? (
                    <>
                      <div className="flex flex-wrap items-center gap-2.5 text-xs">
                        <span className="font-bold text-[#111111] dark:text-[#F5F4EF]">
                          Owner diagnostics unlocked for {result.domain}
                        </span>
                        <button
                          type="button"
                          onClick={() => setOwnershipChoice(null)}
                          className="cursor-pointer font-mono text-[11px] font-semibold text-[#52524E] underline underline-offset-2 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#F5F4EF]"
                        >
                          Change
                        </button>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <a
                          href={`/domain-health-checker?domain=${encodeURIComponent(result.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-primary h-9 px-3.5 text-xs"
                        >
                          <span>Run Health Check</span>
                          <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        </a>
                        <a
                          href={`/bulk-dns-checker?domain=${encodeURIComponent(result.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                        >
                          <span>DNS &amp; MX</span>
                        </a>
                        <a
                          href={`/bulk-ssl-checker?domain=${encodeURIComponent(result.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                        >
                          <span>SSL Certs</span>
                        </a>
                        <a
                          href={`/bulk-spf-dmarc-checker?domain=${encodeURIComponent(result.domain)}&owned=1`}
                          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                        >
                          <span>SPF &amp; DMARC</span>
                        </a>
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="flex flex-wrap items-center gap-2.5 text-xs">
                        <span className="font-medium text-[#2A2A28] dark:text-[#D6D5CE]">
                          Viewing as a buyer. Owner diagnostics hidden.
                        </span>
                        <button
                          type="button"
                          onClick={() => setOwnershipChoice('owner')}
                          className="cursor-pointer font-mono text-[11px] font-semibold text-[#52524E] underline underline-offset-2 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#F5F4EF]"
                        >
                          Actually, I own this
                        </button>
                      </div>
                      <button
                        type="button"
                        onClick={scrollToAlternatives}
                        className="brutal-btn brutal-btn-primary h-9 px-3.5 text-xs"
                      >
                        <span>Jump to similar names</span>
                      </button>
                    </>
                  )}
                </div>
              )}
            </section>

            {/* PRE-BUY RISK & REPUTATION DOSSIER */}
            {(result.preBuyVerdict || result.safeBrowsing || result.dnsThreatFilters || result.certHistory) && (
              <section
                aria-label="Pre-buy risk and reputation dossier"
                className="brutal-card overflow-hidden"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#111111] bg-[#111111] px-4 py-3 text-white">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-display text-sm font-bold text-white">
                      Pre-Buy Risk &amp; Reputation Dossier
                    </span>
                    {result.preBuyVerdict && (
                      <span
                        className={`brutal-badge ${
                          result.preBuyVerdict.level === 'high_risk'
                            ? 'status-FAIL'
                            : result.preBuyVerdict.level === 'review'
                              ? 'status-WARN'
                              : result.preBuyVerdict.level === 'clean'
                                ? 'status-PASS'
                                : 'status-UNAVAILABLE'
                        }`}
                      >
                        {result.preBuyVerdict.label}
                      </span>
                    )}
                  </div>
                  <a
                    href={`/safe-browsing-checker?domain=${encodeURIComponent(result.domain)}`}
                    className="font-mono text-[11px] font-semibold text-[#B7F52A] underline underline-offset-4 hover:text-white"
                  >
                    Open Safe Browsing Checker &rarr;
                  </a>
                </div>

                <div className="space-y-4 p-4">
                  {result.preBuyVerdict && (
                    <div className="space-y-1">
                      <p className="text-sm font-semibold text-[#111111] dark:text-[#F5F4EF]">
                        {result.preBuyVerdict.summary}
                      </p>
                      {result.preBuyVerdict.reasons.length > 0 && (
                        <ul className="list-disc space-y-0.5 pl-5 text-xs text-[#2A2A28] dark:text-[#D6D5CE]">
                          {result.preBuyVerdict.reasons.map((reason) => (
                            <li key={reason}>{reason}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}

                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
                    {/* Google Safe Browsing */}
                    <div className="border-2 border-[#111111]/25 bg-[#F7F6F2] p-3 dark:border-[#353530] dark:bg-[#232320]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                          Google Safe Browsing
                        </span>
                        <span
                          className={`brutal-badge ${
                            result.safeBrowsing?.status === 'flagged'
                              ? 'status-FAIL'
                              : result.safeBrowsing?.status === 'clean'
                                ? 'status-PASS'
                                : 'status-UNAVAILABLE'
                          }`}
                        >
                          {result.safeBrowsing?.status === 'flagged'
                            ? 'FLAGGED'
                            : result.safeBrowsing?.status === 'clean'
                              ? 'CLEAN'
                              : 'CHECK'}
                        </span>
                      </div>
                      <p className="mt-2 text-xs text-[#2A2A28] dark:text-[#D6D5CE]">
                        {result.safeBrowsing?.note ?? 'Verify status directly on Google Transparency Report.'}
                      </p>
                      {result.safeBrowsing?.threats.length ? (
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {result.safeBrowsing.threats.map((t) => (
                            <span
                              key={t}
                              className="border border-[#C81E1E] bg-[#FF4D4D]/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#C81E1E] dark:text-[#FCA5A5]"
                            >
                              {t}
                            </span>
                          ))}
                        </div>
                      ) : null}
                      {result.safeBrowsing?.transparencyReportUrl && (
                        <a
                          href={result.safeBrowsing.transparencyReportUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="mt-2 inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#111111] underline underline-offset-2 hover:text-[#2A7A00] dark:text-[#B7F52A]"
                        >
                          <span>Google report</span>
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        </a>
                      )}
                    </div>

                    {/* DNS Threat Filters */}
                    <div className="border-2 border-[#111111]/25 bg-[#F7F6F2] p-3 dark:border-[#353530] dark:bg-[#232320]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                          DNS Threat Filters
                        </span>
                        <span
                          className={`brutal-badge ${
                            result.dnsThreatFilters?.status === 'blocked'
                              ? 'status-FAIL'
                              : result.dnsThreatFilters?.status === 'clean'
                                ? 'status-PASS'
                                : 'status-UNAVAILABLE'
                          }`}
                        >
                          {result.dnsThreatFilters?.status === 'blocked'
                            ? 'BLOCKED'
                            : result.dnsThreatFilters?.status === 'clean'
                              ? 'CLEAN'
                              : 'N/A'}
                        </span>
                      </div>
                      <ul className="mt-2 space-y-1 font-mono text-[11px] text-[#2A2A28] dark:text-[#D6D5CE]">
                        {result.dnsThreatFilters?.providers.map((p) => (
                          <li key={p.provider} className="flex items-center justify-between gap-2">
                            <span className="truncate">{p.provider}</span>
                            <span
                              className={`font-bold uppercase ${
                                p.status === 'blocked'
                                  ? 'text-[#C81E1E] dark:text-[#FCA5A5]'
                                  : p.status === 'clean'
                                    ? 'text-[#2A7A00] dark:text-[#B7F52A]'
                                    : 'text-[#52524E]'
                              }`}
                            >
                              {p.status === 'not_applicable' ? 'n/a' : p.status}
                            </span>
                          </li>
                        ))}
                      </ul>
                      <p className="mt-1.5 text-[11px] text-[#52524E]">{result.safety.note}</p>
                    </div>

                    {/* Wayback Archive Signals */}
                    <div className="border-2 border-[#111111]/25 bg-[#F7F6F2] p-3 dark:border-[#353530] dark:bg-[#232320]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                          Wayback Signals
                        </span>
                        <span
                          className={`brutal-badge ${
                            (result.history.suspiciousPathCount ?? 0) >= 3
                              ? 'status-FAIL'
                              : result.history.status === 'found'
                                ? 'status-WARN'
                                : result.history.status === 'none'
                                  ? 'status-PASS'
                                  : 'status-UNAVAILABLE'
                          }`}
                        >
                          {(result.history.suspiciousPathCount ?? 0) >= 3
                            ? 'SPAM'
                            : result.history.status === 'found'
                              ? 'ARCHIVE'
                              : result.history.status === 'none'
                                ? 'NONE'
                                : 'N/A'}
                        </span>
                      </div>
                      <p className="mt-2 text-xs text-[#2A2A28] dark:text-[#D6D5CE]">
                        {result.history.note}
                      </p>
                      {result.history.redirectRatio !== null &&
                        result.history.redirectRatio !== undefined && (
                          <div className="mt-1 font-mono text-[11px] text-[#52524E]">
                            Redirect captures: {Math.round(result.history.redirectRatio * 100)}%
                          </div>
                        )}
                      <a
                        href={result.history.waybackUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="mt-2 inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#111111] underline underline-offset-2 hover:text-[#2A7A00] dark:text-[#B7F52A]"
                      >
                        <span>Past snapshots</span>
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    </div>

                    {/* Certificate Transparency (crt.sh) */}
                    <div className="border-2 border-[#111111]/25 bg-[#F7F6F2] p-3 dark:border-[#353530] dark:bg-[#232320]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                          SSL Cert History
                        </span>
                        <span
                          className={`brutal-badge ${
                            result.certHistory?.hasSubdomainBurst
                              ? 'status-WARN'
                              : result.certHistory?.status === 'found'
                                ? 'status-WARN'
                                : result.certHistory?.status === 'none'
                                  ? 'status-PASS'
                                  : 'status-UNAVAILABLE'
                          }`}
                        >
                          {result.certHistory?.status === 'found'
                            ? `${result.certHistory.totalCerts}`
                            : result.certHistory?.status === 'none'
                              ? '0'
                              : 'N/A'}
                        </span>
                      </div>
                      <p className="mt-2 text-xs text-[#2A2A28] dark:text-[#D6D5CE]">
                        {result.certHistory?.note ?? 'Certificate Transparency lookup unavailable.'}
                      </p>
                      {result.certHistory && result.certHistory.sampleSubdomains.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {result.certHistory.sampleSubdomains.slice(0, 4).map((sub) => (
                            <span
                              key={sub}
                              className="truncate border border-[#111111]/20 bg-white px-1.5 py-0.5 font-mono text-[10px] text-[#111111] dark:border-[#4A4A43] dark:bg-[#1A1A18] dark:text-[#D6D5CE]"
                            >
                              {sub}
                            </span>
                          ))}
                        </div>
                      )}
                      {result.certHistory?.crtShUrl && (
                        <a
                          href={result.certHistory.crtShUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="mt-2 inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#111111] underline underline-offset-2 hover:text-[#2A7A00] dark:text-[#B7F52A]"
                        >
                          <span>Inspect CT logs</span>
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        </a>
                      )}
                    </div>
                  </div>
                </div>
              </section>
            )}

            {/* SECTION 1: Asymmetric 2-Column Editorial Core (7 cols Record Sheet / 5 cols Preview & Score) */}
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
              {/* LEFT (7 cols): Ownership, Timeline & DNS Record Sheet */}
              <section
                aria-label="Ownership, timeline, and DNS record sheet"
                className="brutal-card overflow-hidden lg:col-span-7"
              >
                <div className="flex items-center justify-between gap-2 border-b-2 border-[#111111] bg-[#111111] px-4 py-3 text-white">
                  <div className="flex items-center gap-2 font-display text-sm font-bold text-white">
                    <History className="h-4 w-4 shrink-0 text-[#B7F52A]" aria-hidden="true" />
                    <span>Ownership, Timeline &amp; DNS Record Sheet</span>
                  </div>
                  <span className="font-mono text-[10px] uppercase tracking-wider text-[#B7F52A]">
                    {result.registration.source}
                  </span>
                </div>

                {/* Archive Span Bar */}
                <div className="border-b-2 border-[#111111]/15 bg-[#F7F6F2] px-4 py-3.5 dark:border-[#353530] dark:bg-[#232320]">
                  <div className="flex items-center justify-between font-mono text-[11px] text-[#52524E]">
                    <span>Archive span: {timelineStart}</span>
                    <span>{currentYear}</span>
                  </div>
                  <div className="mt-1.5 h-2.5 w-full overflow-hidden border-2 border-[#111111] bg-white dark:border-[#4A4A43] dark:bg-[#141412]">
                    {result.availability === 'available' ? (
                      <div className="h-full w-full bg-[#2A7A00] dark:bg-[#B7F52A]" />
                    ) : result.availability === 'taken' ? (
                      <div
                        className="h-full bg-[#C81E1E] dark:bg-[#DC2626]"
                        style={{
                          marginLeft: `${regStartPct}%`,
                          width: `${Math.max(8, 100 - regStartPct)}%`,
                        }}
                      />
                    ) : (
                      <div className="h-full w-full bg-[#C98A00] dark:bg-[#F5C423]" />
                    )}
                  </div>
                  <div className="mt-1.5 font-mono text-[11px] text-[#2A2A28] dark:text-[#D6D5CE]">
                    {result.availability === 'available'
                      ? 'No active registration recorded'
                      : result.availability === 'taken'
                        ? earliestYear
                          ? `Recorded history since ${earliestYear}`
                          : 'Active registration confirmed'
                        : 'Verify status directly at a registrar'}
                  </div>
                </div>

                {/* Key-Value Ledger Table */}
                <dl className="divide-y divide-[#111111]/12 dark:divide-white/10">
                  {[
                    { label: 'Registrar', value: result.registration.registrar ?? 'Not shared' },
                    { label: 'Registered', value: formatDateLabel(result.registration.createdAt) },
                    { label: 'Expires', value: formatDateLabel(result.registration.expiresAt) },
                    { label: 'Last Updated', value: formatDateLabel(result.registration.updatedAt) },
                    {
                      label: 'Domain Age',
                      value:
                        result.registration.ageYears !== null
                          ? `${result.registration.ageYears} years`
                          : 'Not shared',
                    },
                    {
                      label: 'DNSSEC',
                      value:
                        result.dns.dnssec === 'signed'
                          ? 'Signed (DS record present)'
                          : result.dns.dnssec === 'unsigned'
                            ? 'Unsigned'
                            : 'Unknown',
                    },
                    {
                      label: 'Mail Host',
                      value:
                        result.dns.mailProvider ??
                        (result.dns.mxHosts.length > 0 ? 'Custom mail server' : 'None detected'),
                    },
                    {
                      label: 'Safety Status',
                      value:
                        result.safety.status === 'flagged'
                          ? 'Flagged on public safety list'
                          : result.safety.status === 'clean'
                            ? 'Not flagged on checked lists'
                            : 'Check unavailable',
                    },
                    { label: 'Past Snapshots', value: shortHistoryLabel(result) },
                  ].map((row) => (
                    <div
                      key={row.label}
                      className="flex flex-col gap-0.5 px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                    >
                      <dt className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52524E]">
                        {row.label}
                      </dt>
                      <dd className="break-all font-mono text-xs font-bold text-[#111111] sm:text-right">
                        {row.value}
                      </dd>
                    </div>
                  ))}
                </dl>

                {/* Nameservers & EPP Locks */}
                {(result.dns.ns.length > 0 || result.registration.eppStatus.length > 0) && (
                  <div className="space-y-3 border-t-2 border-[#111111]/15 bg-[#F7F6F2] px-4 py-3.5 dark:border-[#353530] dark:bg-[#232320]">
                    {result.dns.ns.length > 0 && (
                      <div>
                        <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                          Nameservers ({result.dns.ns.length})
                        </div>
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          {result.dns.ns.slice(0, 6).map((ns) => (
                            <span
                              key={ns}
                              className="border border-[#111111]/25 bg-white px-2 py-0.5 font-mono text-[11px] text-[#111111] dark:border-[#4A4A43] dark:bg-[#1A1A18] dark:text-[#F5F4EF]"
                            >
                              {ns}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {result.registration.eppStatus.length > 0 && (
                      <div>
                        <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                          Domain Status Locks (EPP)
                        </div>
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          {result.registration.eppStatus.slice(0, 6).map((code) => (
                            <span
                              key={code}
                              className="border border-[#111111]/20 bg-white px-2 py-0.5 font-mono text-[10px] text-[#2A2A28] dark:border-[#4A4A43] dark:bg-[#1A1A18] dark:text-[#D6D5CE]"
                            >
                              {code}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                <div className="flex flex-wrap gap-2 border-t-2 border-[#111111]/15 p-4 dark:border-[#353530]">
                  <a
                    href={result.history.waybackUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="brutal-btn brutal-btn-secondary h-9 flex-1 px-3 text-xs"
                  >
                    <span>Open Past Snapshots</span>
                    <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                  </a>
                  <a
                    href={result.googleSearchUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="brutal-btn brutal-btn-secondary h-9 flex-1 px-3 text-xs"
                  >
                    <span>Check Google Index</span>
                    <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                  </a>
                  <a
                    href={`/domain-health-checker?domain=${encodeURIComponent(result.domain)}`}
                    className="brutal-btn brutal-btn-dark h-9 flex-1 px-3 text-xs"
                  >
                    <span>Full Health Check</span>
                    <ArrowRight className="h-3 w-3 shrink-0" aria-hidden="true" />
                  </a>
                </div>
              </section>

              {/* RIGHT (5 cols): Live Homepage Card + Name Quality Scorecard */}
              <div className="space-y-5 lg:col-span-5">
                <section aria-label="Live homepage card" className="brutal-card overflow-hidden">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#111111] bg-[#F7F6F2] px-4 py-2.5 dark:border-[#353530] dark:bg-[#232320]">
                    <div className="flex items-center gap-1.5 font-display text-sm font-bold text-[#111111]">
                      <Monitor className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>Live Homepage</span>
                    </div>
                    <div className="flex items-center gap-1" role="tablist" aria-label="Card display mode">
                      {(
                        [
                          { id: 'default', label: 'Web Card' },
                          { id: 'google', label: 'Search Snippet' },
                          { id: 'x', label: 'Social Card' },
                        ] as const
                      ).map((tab) => (
                        <button
                          key={tab.id}
                          type="button"
                          role="tab"
                          aria-selected={previewMode === tab.id}
                          onClick={() => setPreviewMode(tab.id)}
                          className={`h-7 cursor-pointer border px-2 font-mono text-[10px] font-bold transition-colors ${
                            previewMode === tab.id
                              ? 'border-[#111111] bg-[#B7F52A] text-[#111111] dark:border-[#B7F52A]'
                              : 'border-transparent text-[#52524E] hover:border-[#111111]/30 hover:text-[#111111] dark:hover:text-[#F5F4EF]'
                          }`}
                        >
                          {tab.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="p-4">
                    {!result.preview.reachable ? (
                      <div className="flex flex-col items-center justify-center border-2 border-dashed border-[#111111]/20 bg-[#F7F6F2] px-4 py-8 text-center dark:border-[#353530] dark:bg-[#232320]">
                        <Globe className="h-7 w-7 text-[#52524E]" aria-hidden="true" />
                        <p className="mt-2 text-sm font-semibold text-[#111111]">
                          No live website responded
                        </p>
                        <p className="mt-1 text-xs text-[#52524E]">{result.preview.note}</p>
                      </div>
                    ) : previewMode === 'google' ? (
                      <div className="space-y-1 border-2 border-[#111111]/15 bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
                        <div className="flex items-center gap-2 text-xs text-[#52524E]">
                          {result.preview.favicon && !faviconFailed ? (
                            <img
                              src={result.preview.favicon}
                              alt=""
                              width={16}
                              height={16}
                              className="h-4 w-4 shrink-0 rounded-sm object-contain"
                              onError={() => setFaviconFailed(true)}
                            />
                          ) : (
                            <Globe className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          )}
                          <span className="truncate font-mono">{result.preview.finalUrl ?? `https://${result.domain}`}</span>
                        </div>
                        <div className="text-base font-bold leading-snug text-[#1A0DAB] dark:text-[#93C5FD]">
                          {result.preview.title ?? result.domain}
                        </div>
                        <p className="line-clamp-3 text-xs leading-relaxed text-[#2A2A28] dark:text-[#D6D5CE]">
                          {result.preview.description ?? 'No meta description published on the homepage.'}
                        </p>
                      </div>
                    ) : (
                      <div className="space-y-3">
                        <div className="overflow-hidden border-2 border-[#111111] bg-[#111111] dark:border-[#353530]">
                          {result.preview.image && !imgFailed ? (
                            <img
                              src={result.preview.image}
                              alt={result.preview.title ?? `${result.domain} preview`}
                              className={`w-full object-cover ${
                                previewMode === 'x' ? 'aspect-[2/1]' : 'aspect-[1.91/1]'
                              }`}
                              onError={() => setImgFailed(true)}
                            />
                          ) : (
                            <div className="flex aspect-[1.91/1] w-full flex-col items-center justify-center bg-[#111110] px-4 text-center">
                              <span className="break-all font-display text-2xl font-bold tracking-tight text-[#B7F52A] sm:text-3xl">
                                {result.sld}
                                <span className="text-white">.{result.tld}</span>
                              </span>
                              <span className="mt-1 font-mono text-[10px] uppercase tracking-wider text-[#9B9A92]">
                                No social preview image published
                              </span>
                            </div>
                          )}
                        </div>

                        <div className="space-y-1">
                          <div className="flex items-center gap-2 text-xs text-[#52524E]">
                            {result.preview.favicon && !faviconFailed ? (
                              <img
                                src={result.preview.favicon}
                                alt=""
                                width={16}
                                height={16}
                                className="h-4 w-4 shrink-0 object-contain"
                                onError={() => setFaviconFailed(true)}
                              />
                            ) : (
                              <Globe className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                            )}
                            <span className="truncate font-mono">
                              {previewMode === 'x' ? result.domain : result.preview.siteName ?? result.domain}
                            </span>
                            {result.preview.statusCode && (
                              <span className="ml-auto shrink-0 font-mono text-[10px]">
                                HTTP {result.preview.statusCode}
                              </span>
                            )}
                          </div>
                          <div className="font-display text-base font-bold leading-snug text-[#111111]">
                            {result.preview.title ?? result.domain}
                          </div>
                          {result.preview.description && (
                            <p className="line-clamp-3 text-xs leading-relaxed text-[#2A2A28] dark:text-[#D6D5CE]">
                              {result.preview.description}
                            </p>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                </section>

                {/* Name Quality Scorecard */}
                <section aria-label="Name quality scorecard" className="brutal-card overflow-hidden">
                  <div className="flex items-center justify-between gap-2 border-b-2 border-[#111111] bg-[#F7F6F2] px-4 py-2.5 dark:border-[#353530] dark:bg-[#232320]">
                    <div className="flex items-center gap-1.5 font-display text-sm font-bold text-[#111111]">
                      <Gauge className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>Name Quality Scorecard</span>
                    </div>
                    <span className={`brutal-badge-compact ${scoreBadgeClass(result.nameScore.label)}`}>
                      {result.nameScore.overall}/100
                    </span>
                  </div>

                  <div className="space-y-3 p-4">
                    <div className="space-y-2.5">
                      {(
                        [
                          { label: 'Length & Brand', value: result.nameScore.breakdown.brandable },
                          { label: 'Readability', value: result.nameScore.breakdown.pronunciation },
                          { label: 'TLD Strength', value: result.nameScore.breakdown.extension },
                          { label: 'Hygiene', value: result.nameScore.breakdown.cleanliness },
                        ] as const
                      ).map((metric) => (
                        <div key={metric.label} className="space-y-1">
                          <div className="flex items-center justify-between font-mono text-xs">
                            <span className="text-[#2A2A28] dark:text-[#D6D5CE]">{metric.label}</span>
                            <span className="font-bold tabular-nums text-[#111111]">
                              {metric.value}/100
                            </span>
                          </div>
                          <div className="h-2 w-full border border-[#111111]/25 bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#141412]">
                            <div
                              className={`h-full transition-all duration-300 ${scoreBarColor(metric.value)}`}
                              style={{ width: `${metric.value}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>

                    <p className="border-t border-[#111111]/10 pt-2.5 text-[11px] leading-relaxed text-[#52524E]">
                      {result.nameScore.note}
                    </p>
                  </div>
                </section>
              </div>
            </div>

            {/* SECTION 2: Full-Width 2-Column Name Discovery */}
            <div
              ref={alternativesSectionRef}
              className="grid scroll-mt-24 grid-cols-1 gap-5 lg:grid-cols-2"
            >
              <AlternativeListCard
                title="Similar Names Checked Live"
                icon={<Sparkles className="h-4 w-4 shrink-0" aria-hidden="true" />}
                items={result.alternatives}
                savedSet={savedSet}
                onInspect={handleInspectAlternative}
                onToggleSave={(alt) =>
                  toggleSaveEntry({
                    domain: alt.domain,
                    availability: alt.availability,
                    verificationSource: alt.verificationSource,
                    registrar: alt.registrar,
                    historyNote: 'Saved from Research',
                  })
                }
              />

              <SiblingExtensionsCard
                title="Same Name Across Other Extensions"
                icon={<Layers className="h-4 w-4 shrink-0" aria-hidden="true" />}
                items={result.extensions}
                savedSet={savedSet}
                onInspect={handleInspectAlternative}
                onToggleSave={(alt) =>
                  toggleSaveEntry({
                    domain: alt.domain,
                    availability: alt.availability,
                    verificationSource: alt.verificationSource,
                    registrar: alt.registrar,
                    historyNote: 'Saved from Research',
                  })
                }
              />
            </div>
          </div>
          );
        })()}
    </div>
  );
}

function AlternativeListCard({
  title,
  icon,
  items,
  savedSet,
  onInspect,
  onToggleSave,
}: {
  title: string;
  icon: React.ReactNode;
  items: AlternativeDomainItem[];
  savedSet: Set<string>;
  onInspect: (domain: string) => void;
  onToggleSave: (item: AlternativeDomainItem) => void;
}) {
  return (
    <section aria-label={title} className="brutal-card overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b-2 border-[#111111] bg-[#F7F6F2] px-4 py-2.5 dark:border-[#353530] dark:bg-[#232320]">
        <div className="flex items-center gap-1.5 font-display text-sm font-bold text-[#111111]">
          {icon}
          <span>{title}</span>
        </div>
        <span className="font-mono text-[10px] tabular-nums text-[#52524E]">
          {items.filter((i) => i.availability === 'available').length} available
        </span>
      </div>

      <ul className="divide-y divide-[#111111]/10 px-4 py-1 dark:divide-white/8">
        {items.map((alt) => {
          const isSaved = savedSet.has(alt.domain);
          return (
            <li key={alt.domain} className="flex items-center justify-between gap-2 py-2.5">
              <button
                type="button"
                onClick={() => onInspect(alt.domain)}
                className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-left"
              >
                <span
                  className={`h-2 w-2 shrink-0 rounded-full ${statusDotClass(alt.availability)}`}
                  aria-hidden="true"
                />
                <span className="truncate font-mono text-xs font-medium text-[#111111] hover:underline dark:text-[#E5E4DE]">
                  {alt.domain}
                </span>
              </button>

              <div className="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => onInspect(alt.domain)}
                  className={`inline-flex h-7 min-w-[66px] cursor-pointer items-center justify-center border px-2 font-mono text-[10px] font-bold transition-colors ${
                    alt.availability === 'available'
                      ? 'border-[#111111] bg-[#B7F52A] text-[#111111] hover:bg-[#C6F854] dark:border-[#B7F52A]'
                      : alt.availability === 'taken'
                        ? 'border-[#111111]/35 bg-[#F7F6F2] text-[#111111] hover:border-[#111111] hover:bg-[#111111] hover:text-[#B7F52A] dark:border-[#4A4A43] dark:bg-[#232320] dark:text-[#F5F4EF] dark:hover:bg-[#B7F52A] dark:hover:text-[#111111]'
                        : 'border-[#9A6700]/60 bg-[#FFD026]/25 text-[#7A5600] hover:bg-[#FFD026] hover:text-[#111111] dark:border-[#F5C423]/50 dark:bg-[#F5C423]/15 dark:text-[#FCD34D] dark:hover:bg-[#F5C423] dark:hover:text-[#111111]'
                  }`}
                >
                  {alt.availability === 'available'
                    ? 'Open'
                    : alt.availability === 'taken'
                      ? 'Inspect'
                      : 'Verify'}
                </button>
                <button
                  type="button"
                  aria-pressed={isSaved}
                  aria-label={isSaved ? `Remove ${alt.domain} from saved` : `Save ${alt.domain}`}
                  onClick={() => onToggleSave(alt)}
                  className={`inline-flex h-7 w-7 cursor-pointer items-center justify-center border transition-colors ${
                    isSaved
                      ? 'border-[#111111] bg-[#B7F52A] text-[#111111] dark:border-[#B7F52A]'
                      : 'border-[#111111]/20 text-[#52524E] hover:border-[#111111] hover:text-[#111111] dark:border-[#353530] dark:text-[#9B9A92] dark:hover:border-[#B7F52A]'
                  }`}
                >
                  <Bookmark className={`h-3.5 w-3.5 ${isSaved ? 'fill-current' : ''}`} aria-hidden="true" />
                </button>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function SiblingExtensionsCard({
  title,
  icon,
  items,
  savedSet,
  onInspect,
  onToggleSave,
}: {
  title: string;
  icon: React.ReactNode;
  items: AlternativeDomainItem[];
  savedSet: Set<string>;
  onInspect: (domain: string) => void;
  onToggleSave: (item: AlternativeDomainItem) => void;
}) {
  return (
    <section aria-label={title} className="brutal-card overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b-2 border-[#111111] bg-[#F7F6F2] px-4 py-2.5 dark:border-[#353530] dark:bg-[#232320]">
        <div className="flex items-center gap-1.5 font-display text-sm font-bold text-[#111111]">
          {icon}
          <span>{title}</span>
        </div>
        <span className="font-mono text-[10px] tabular-nums text-[#52524E]">
          {items.filter((i) => i.availability === 'available').length} open
        </span>
      </div>

      <ul className="grid grid-cols-1 gap-2 p-4 sm:grid-cols-2">
        {items.map((ext) => {
          const isSaved = savedSet.has(ext.domain);
          const stripeClass =
            ext.availability === 'available'
              ? 'border-l-4 border-l-[#2A7A00] dark:border-l-[#B7F52A]'
              : ext.availability === 'taken'
                ? 'border-l-4 border-l-[#C81E1E] dark:border-l-[#DC2626]'
                : 'border-l-4 border-l-[#C98A00] dark:border-l-[#F5C423]';
          return (
            <li
              key={ext.domain}
              className={`flex items-center justify-between gap-2 border-2 border-[#111111]/20 bg-[#F7F6F2] px-3 py-2 transition-colors hover:border-[#111111] dark:border-[#353530] dark:bg-[#232320] dark:hover:border-[#B7F52A] ${stripeClass}`}
            >
              <button
                type="button"
                onClick={() => onInspect(ext.domain)}
                className="min-w-0 flex-1 cursor-pointer text-left"
              >
                <div className="truncate font-mono text-xs font-bold text-[#111111] dark:text-[#F5F4EF]">
                  {ext.domain}
                </div>
                <div className="font-mono text-[10px] uppercase text-[#52524E]">
                  {ext.availability === 'available'
                    ? 'Open'
                    : ext.availability === 'taken'
                      ? 'Registered'
                      : 'Unconfirmed'}
                </div>
              </button>
              <button
                type="button"
                aria-pressed={isSaved}
                aria-label={isSaved ? `Remove ${ext.domain} from saved` : `Save ${ext.domain}`}
                onClick={() => onToggleSave(ext)}
                className={`inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center border transition-colors ${
                  isSaved
                    ? 'border-[#111111] bg-[#B7F52A] text-[#111111] dark:border-[#B7F52A]'
                    : 'border-[#111111]/20 bg-white text-[#52524E] hover:border-[#111111] hover:text-[#111111] dark:border-[#4A4A43] dark:bg-[#1A1A18] dark:text-[#9B9A92] dark:hover:border-[#B7F52A]'
                }`}
              >
                <Bookmark className={`h-3.5 w-3.5 ${isSaved ? 'fill-current' : ''}`} aria-hidden="true" />
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
