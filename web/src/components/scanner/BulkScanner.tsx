import {
  memo,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type KeyboardEvent,
} from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUpDown,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Download,
  FileText,
  HelpCircle,
  Layers,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  Share2,
  SlidersHorizontal,
  Sparkles,
  Square,
  X,
} from 'lucide-react';
import { lookupKnownBrand, type KnownBrandInfo } from '../../data/knownBrands';
import type {
  CheckStatus,
  DiagnosticFocus,
  DomainDiagnosticResult,
  StreamEvent,
} from '../../types/diagnostics';
import {
  MAX_INPUT_CHARS,
  MAX_PER_SCAN,
  extractDomains,
  type ExtractionResult,
} from '../../utils/domainExtractor';
import { DomainHealthReport } from './DomainHealthReport';
import { buildMarkdownReport, downloadCsvReport } from './exporters';
import { FocusedSingleReport, getModuleStatusForFocus } from './FocusedSingleReport';
import { printAuditPdfReport } from './pdfReport';
import { buildDomainActionPlan } from './remediation';
import { ResultDrawer, type DrawerTab } from './ResultDrawer';
import { StatusPill } from './StatusPill';
import { getToolModeConfig, ToolModePills, ToolModeStrip } from './toolModes';
import { WaitlistBar } from './WaitlistBar';

declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string;
          action?: string;
          theme?: 'light' | 'dark' | 'auto';
          callback?: (token: string) => void;
          'expired-callback'?: () => void;
          'error-callback'?: () => void;
        }
      ) => string;
      reset: (widgetId: string) => void;
      remove: (widgetId: string) => void;
    };
  }
}

interface BulkScannerProps {
  defaultFocus?: DiagnosticFocus;
  apiBaseUrl?: string;
  waitlistWebhookUrl?: string;
  turnstileSiteKey?: string;
  placeholder?: string;
  sampleDomains?: string[];
  ctaLabel?: string;
}

type SortMode = 'urgent' | 'score_asc' | 'score_desc' | 'domain' | 'order';
type InputMode = 'single' | 'bulk';

interface QuotaState {
  perScanLimit: number;
  hour: { remaining: number; limit: number; resetAt: number };
  day: { remaining: number; limit: number; resetAt: number };
}

const MAX_FREE_DOMAINS = MAX_PER_SCAN;
const DEFAULT_PLACEHOLDER =
  'Paste up to 10 domains, URLs, or emails (one per line or comma-separated)';
const PREV_SNAPSHOTS_KEY = 'dc_prev_snapshots_v1';

const EMPTY_EXTRACTION: ExtractionResult = {
  valid: [],
  overflow: [],
  totalValidFound: 0,
  duplicatesRemoved: 0,
  emailsExtracted: 0,
  ignoredLines: [],
  truncated: false,
};

const SCAN_CATEGORIES: ReadonlyArray<{ label: string; detail: string }> = [
  { label: 'Website connection & DNS', detail: 'Checking domain lookup and backup nameservers' },
  { label: 'Website security & redirects', detail: 'Checking HTTPS certificate and redirects' },
  { label: 'Email delivery settings', detail: 'Checking mail servers, SPF, and DMARC' },
  { label: 'Domain registration & safety', detail: 'Checking renewal date and public warning lists' },
];

const FOCUS_TABS: ReadonlyArray<{ id: DiagnosticFocus; label: string }> = [
  { id: 'overview', label: 'Summary' },
  { id: 'dns', label: 'DNS & Mail' },
  { id: 'ssl', label: 'SSL / TLS' },
  { id: 'email', label: 'Email Auth' },
  { id: 'rdns', label: 'Reverse DNS' },
  { id: 'redirect', label: 'Redirects' },
];

function parseQuotaFromHeaders(headers: Headers): QuotaState | null {
  const hourRemaining = Number.parseInt(headers.get('X-Quota-Hour-Remaining') ?? '', 10);
  const hourLimit = Number.parseInt(headers.get('X-Quota-Hour-Limit') ?? '', 10);
  const hourResetAt = Number.parseInt(headers.get('X-Quota-Hour-Reset') ?? '', 10);
  const dayRemaining = Number.parseInt(headers.get('X-Quota-Day-Remaining') ?? '', 10);
  const dayLimit = Number.parseInt(headers.get('X-Quota-Day-Limit') ?? '', 10);
  const dayResetAt = Number.parseInt(headers.get('X-Quota-Day-Reset') ?? '', 10);

  if (
    !Number.isFinite(hourRemaining) ||
    !Number.isFinite(hourLimit) ||
    !Number.isFinite(hourResetAt) ||
    !Number.isFinite(dayRemaining) ||
    !Number.isFinite(dayLimit) ||
    !Number.isFinite(dayResetAt)
  ) {
    return null;
  }

  return {
    perScanLimit: MAX_FREE_DOMAINS,
    hour: {
      remaining: Math.max(0, hourRemaining),
      limit: Math.max(1, hourLimit),
      resetAt: hourResetAt,
    },
    day: {
      remaining: Math.max(0, dayRemaining),
      limit: Math.max(1, dayLimit),
      resetAt: dayResetAt,
    },
  };
}

function formatResetCountdown(resetAtMs: number, nowMs: number): string {
  const diffMs = Math.max(0, resetAtMs - nowMs);
  if (diffMs <= 60_000) return '<1m';
  const totalMinutes = Math.ceil(diffMs / 60_000);
  if (totalMinutes < 60) return `${totalMinutes}m`;
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
}

function focusToDrawerTab(focus: DiagnosticFocus): DrawerTab {
  switch (focus) {
    case 'ssl':
      return 'ssl';
    case 'email':
      return 'email';
    case 'redirect':
      return 'redirect';
    case 'dns':
    case 'rdns':
    case 'overview':
    default:
      return 'dns';
  }
}

function statusUrgencyRank(status: CheckStatus): number {
  switch (status) {
    case 'FAIL':
      return 0;
    case 'WARN':
      return 1;
    case 'UNAVAILABLE':
      return 2;
    case 'NOT_CONFIGURED':
      return 3;
    case 'NOT_TESTED':
      return 4;
    case 'INFO':
      return 5;
    case 'PASS':
    default:
      return 6;
  }
}

function readPreviousSnapshots(): Record<string, DomainDiagnosticResult> {
  if (typeof window === 'undefined') return {};
  try {
    const raw = window.sessionStorage.getItem(PREV_SNAPSHOTS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, DomainDiagnosticResult>;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function writePreviousSnapshots(map: Record<string, DomainDiagnosticResult>): void {
  if (typeof window === 'undefined') return;
  try {
    const entries = Object.entries(map).slice(-25);
    window.sessionStorage.setItem(PREV_SNAPSHOTS_KEY, JSON.stringify(Object.fromEntries(entries)));
  } catch {
    // ignore quota errors
  }
}

function formatDnsMeta(dns: DomainDiagnosticResult['dns']): string {
  if (dns.status === 'UNAVAILABLE') return 'DNS unreachable';
  if (dns.a.length === 0 && dns.aaaa.length === 0) return 'No web address';
  if (dns.mxReadiness && dns.mxReadiness.unresolvableHosts.length > 0) return 'Broken mail server';
  if (dns.mailProvider) return dns.mailProvider;
  if (dns.mx.length > 0) return 'Custom mail server';
  return dns.a[0] ?? 'No mail server';
}

function formatEmailMeta(email: DomainDiagnosticResult['emailAuth']): string {
  if (email.status === 'UNAVAILABLE') return 'Incomplete';
  if (email.spf.loopDetected) return 'SPF loop';
  if (email.spf.lookupCount > email.spf.maxLookups) return `SPF ${email.spf.lookupCount}/10 over`;
  if (!email.spf.record && email.dmarc.policy === 'missing') return 'No SPF or DMARC';
  if (!email.spf.record) return 'SPF missing';
  if (email.dmarc.policy === 'missing') return 'DMARC missing';
  if (email.dmarc.policy === 'none') return 'DMARC monitor-only';
  return `SPF ${email.spf.lookupCount}/10 · p=${email.dmarc.policy}`;
}

function formatSslMeta(ssl: DomainDiagnosticResult['ssl']): string {
  if (ssl.connectionState && ssl.connectionState !== 'connected') {
    if (ssl.connectionState === 'connection_refused') return 'HTTPS refused';
    if (ssl.connectionState === 'dns_failed') return 'DNS failed';
    return 'Incomplete';
  }
  if (ssl.errorCode === 'CERT_HAS_EXPIRED') return 'Expired';
  if (ssl.errorCode === 'ERR_TLS_CERT_ALTNAME_INVALID') return 'Wrong address';
  if (!ssl.valid || !ssl.chainValid) return 'Unverified cert';
  if (ssl.daysRemaining !== null) {
    if (ssl.daysRemaining <= 0) return 'Expired';
    if (ssl.daysRemaining <= 30) return `Expires in ${ssl.daysRemaining}d`;
    return `${ssl.daysRemaining}d left`;
  }
  return 'Incomplete';
}

function formatRedirectMeta(redirect: DomainDiagnosticResult['redirect']): string {
  if (redirect.loopDetected) return 'Redirect loop';
  if (redirect.maxHopsExceeded) return 'Too many hops';
  if (redirect.status === 'UNAVAILABLE') return 'Unreachable';
  if (redirect.finalStatusCode !== null && redirect.finalStatusCode >= 400) {
    return `HTTP ${redirect.finalStatusCode}`;
  }
  if (!redirect.upgradesToHttps) return 'No HTTPS redirect';
  return redirect.hopCount === 0
    ? 'Direct HTTPS'
    : `${redirect.hopCount} hop${redirect.hopCount === 1 ? '' : 's'} to HTTPS`;
}

/**
 * Clean scannable domain summary row for bulk Overview results (replaces dense console table).
 */
const BulkSummaryCardRow = memo(function BulkSummaryCardRow({
  row,
  onSelect,
}: {
  row: DomainDiagnosticResult;
  onSelect: (row: DomainDiagnosticResult, tab?: DrawerTab) => void;
}) {
  const plan = useMemo(() => buildDomainActionPlan(row), [row]);
  const rowStatus: CheckStatus =
    plan.criticalCount > 0 || row.overallStatus === 'FAIL'
      ? 'FAIL'
      : plan.warningCount > 0 || row.overallStatus === 'WARN'
        ? 'WARN'
        : plan.hasIncompleteChecks
          ? 'UNAVAILABLE'
          : 'PASS';

  const railClass =
    rowStatus === 'FAIL'
      ? 'border-l-[6px] border-l-[#C81E1E] dark:border-l-[#DC2626]'
      : rowStatus === 'WARN'
        ? 'border-l-[6px] border-l-[#D49B00] dark:border-l-[#F5C423]'
        : rowStatus === 'UNAVAILABLE'
          ? 'border-l-[6px] border-l-[#73736D] dark:border-l-[#6B6A62]'
          : 'border-l-[6px] border-l-[#B7F52A] dark:border-l-[#B7F52A]';

  const topIssue = plan.criticalItems[0] ?? plan.warningItems[0] ?? null;
  const summaryLine = topIssue ? topIssue.title : plan.overallVerdict;

  return (
    <div
      role="button"
      tabIndex={0}
      onClick={() => onSelect(row)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect(row);
        }
      }}
      className={`flex cursor-pointer flex-col gap-3 border-b-2 border-[#111111]/15 bg-white p-4 transition-colors last:border-b-0 hover:bg-[#F7F6F2] sm:flex-row sm:items-center sm:justify-between sm:p-5 dark:border-white/10 dark:bg-[#1A1A18] dark:hover:bg-[#232320] ${railClass}`}
    >
      <div className="min-w-0 flex-1 space-y-1.5">
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill
            status={rowStatus}
            label={
              rowStatus === 'FAIL'
                ? 'Critical'
                : rowStatus === 'WARN'
                  ? 'Warning'
                  : rowStatus === 'UNAVAILABLE'
                    ? 'Incomplete'
                    : 'Healthy'
            }
            compact
          />
          <span className="truncate font-mono text-sm font-bold text-[#111111] sm:text-base">
            {row.domain}
          </span>
        </div>

        <p
          className={`text-sm leading-snug ${
            rowStatus === 'FAIL'
              ? 'font-semibold text-[#111111]'
              : rowStatus === 'WARN'
                ? 'font-medium text-[#111111]'
                : 'text-[#2A2A28]'
          }`}
        >
          {summaryLine}
        </p>

        <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-[#52524E]">
          {plan.criticalCount > 0 && (
            <span className="inline-flex items-center gap-1 font-bold text-[#991B1B] dark:text-[#FCA5A5]">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              {plan.criticalCount} critical
            </span>
          )}
          {plan.warningCount > 0 && (
            <span className="inline-flex items-center gap-1 font-semibold text-[#6B4E00] dark:text-[#FCD34D]">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              {plan.warningCount} warning{plan.warningCount === 1 ? '' : 's'}
            </span>
          )}
          <span className="inline-flex items-center gap-1">
            <CheckCircle2
              className="h-3.5 w-3.5 shrink-0 text-[#3F7A00] dark:text-[#B7F52A]"
              aria-hidden="true"
            />
            {plan.passedCount} passed
          </span>
          {plan.incompleteCount > 0 && (
            <span className="inline-flex items-center gap-1">
              <HelpCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              {plan.incompleteCount} incomplete
            </span>
          )}
          <span className="tabular-nums">
            Score {row.scoring?.overallScore ?? row.score}/100
          </span>
        </div>
      </div>

      <div className="shrink-0">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onSelect(row);
          }}
          className="brutal-btn brutal-btn-secondary min-h-[40px] w-full px-4 text-xs sm:w-auto"
        >
          <span>View report</span>
          <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
});

const SpecializedResultRow = memo(function SpecializedResultRow({
  row,
  focus,
  onSelect,
}: {
  row: DomainDiagnosticResult;
  focus: DiagnosticFocus;
  onSelect: (row: DomainDiagnosticResult, tab?: DrawerTab) => void;
}) {
  const rowStatus = getModuleStatusForFocus(row, focus);
  const rail =
    rowStatus === 'FAIL'
      ? 'border-l-4 border-l-[#C81E1E] dark:border-l-[#DC2626]'
      : rowStatus === 'WARN'
        ? 'border-l-4 border-l-[#D49B00] dark:border-l-[#F5C423]'
        : rowStatus === 'PASS'
          ? 'border-l-4 border-l-[#B7F52A] dark:border-l-[#B7F52A]'
          : 'border-l-4 border-l-[#73736D]';

  return (
    <tr
      onClick={() => onSelect(row, focusToDrawerTab(focus))}
      className="cursor-pointer bg-white align-middle transition-colors hover:bg-[#F7F6F2] dark:bg-[#1A1A18] dark:hover:bg-[#232320]"
    >
      <td className={`px-4 py-3.5 font-mono text-xs font-bold text-[#111111] ${rail}`}>
        {row.domain}
      </td>
      <td className="px-3 py-3.5">
        <StatusPill status={rowStatus} compact />
      </td>
      {focus === 'dns' && (
        <>
          <td className="px-3 py-3.5 font-mono text-xs text-[#2A2A28]">
            {formatDnsMeta(row.dns)}
          </td>
          <td className="px-3 py-3.5 font-mono text-xs text-[#52524E]">
            {row.dns.ns.length} nameserver{row.dns.ns.length === 1 ? '' : 's'}
          </td>
        </>
      )}
      {focus === 'ssl' && (
        <>
          <td className="px-3 py-3.5 font-mono text-xs text-[#2A2A28]">
            {formatSslMeta(row.ssl)}
          </td>
          <td className="px-3 py-3.5 font-mono text-xs text-[#52524E]">
            {row.ssl.protocol ?? 'N/A'}
          </td>
        </>
      )}
      {focus === 'email' && (
        <>
          <td className="px-3 py-3.5 font-mono text-xs text-[#2A2A28]">
            {formatEmailMeta(row.emailAuth)}
          </td>
          <td className="px-3 py-3.5 font-mono text-xs text-[#52524E]">
            {row.emailAuth.dkim.status === 'NOT_TESTED' ? 'Needs selector' : row.emailAuth.dkim.status}
          </td>
        </>
      )}
      {focus === 'rdns' && (
        <>
          <td className="px-3 py-3.5 font-mono text-xs text-[#2A2A28]">
            {row.dns.ptr[0]?.ip ?? 'No IP'}
          </td>
          <td className="max-w-[240px] truncate px-3 py-3.5 font-mono text-xs text-[#52524E]">
            {row.dns.ptr.flatMap((p) => p.hostnames).join(', ') || 'No PTR record'}
          </td>
        </>
      )}
      {focus === 'redirect' && (
        <>
          <td className="px-3 py-3.5 font-mono text-xs text-[#2A2A28]">
            {formatRedirectMeta(row.redirect)}
          </td>
          <td className="max-w-[240px] truncate px-3 py-3.5 font-mono text-xs text-[#52524E]">
            {row.redirect.finalUrl ?? 'Unreachable'}
          </td>
        </>
      )}
      <td className="px-4 py-3.5 text-right">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onSelect(row, focusToDrawerTab(focus));
          }}
          className="inline-flex min-h-[34px] cursor-pointer items-center gap-1 border-2 border-[#111111] bg-[#F7F6F2] px-3 font-mono text-[11px] font-bold text-[#111111] hover:bg-[#B7F52A]"
        >
          <span>View</span>
          <ArrowRight className="h-3 w-3 shrink-0" aria-hidden="true" />
        </button>
      </td>
    </tr>
  );
});

export default function BulkScanner({
  defaultFocus = 'overview',
  apiBaseUrl,
  waitlistWebhookUrl,
  turnstileSiteKey,
  placeholder = DEFAULT_PLACEHOLDER,
  ctaLabel = 'Check domain',
}: BulkScannerProps) {
  const rawApiBase = apiBaseUrl ?? (import.meta.env.PUBLIC_API_URL as string | undefined);
  const resolvedApiBase = (
    rawApiBase !== undefined ? rawApiBase : import.meta.env.DEV ? 'http://localhost:8787' : ''
  ).replace(/\/+$/, '');

  const resolvedWebhook =
    waitlistWebhookUrl ?? (import.meta.env.PUBLIC_WAITLIST_WEBHOOK_URL as string | undefined);

  const resolvedSiteKey = (
    turnstileSiteKey ??
    (import.meta.env.PUBLIC_TURNSTILE_SITE_KEY as string | undefined) ??
    ''
  ).trim();

  const [inputMode, setInputMode] = useState<InputMode>('single');
  const [input, setInput] = useState('');
  const [dkimSelector, setDkimSelector] = useState('');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [focus, setFocus] = useState<DiagnosticFocus>(defaultFocus);
  const [statusFilter, setStatusFilter] = useState<'ALL' | CheckStatus>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortBy, setSortBy] = useState<SortMode>('urgent');
  const [scanning, setScanning] = useState(false);
  const [activeScanLabel, setActiveScanLabel] = useState<string>('');
  const [coldStartNotice, setColdStartNotice] = useState(false);
  const [totalExpected, setTotalExpected] = useState(0);
  const [results, setResults] = useState<DomainDiagnosticResult[]>([]);
  const [previousResultsByDomain, setPreviousResultsByDomain] = useState<
    Record<string, DomainDiagnosticResult>
  >({});
  const [invalidEntries, setInvalidEntries] = useState<Array<{ input: string; reason: string }>>(
    []
  );
  const [truncatedCount, setTruncatedCount] = useState(0);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [scanDurationMs, setScanDurationMs] = useState<number | null>(null);
  const [copiedMarkdown, setCopiedMarkdown] = useState(false);
  const [copiedShareAll, setCopiedShareAll] = useState(false);
  const [pdfPanelOpen, setPdfPanelOpen] = useState(false);
  const [agencyName, setAgencyName] = useState('');
  const [agencyContact, setAgencyContact] = useState('');
  const [selectedDomain, setSelectedDomain] = useState<string | null>(null);
  const [modalInitialTab, setModalInitialTab] = useState<DrawerTab | null>(null);
  const [corporateGate, setCorporateGate] = useState<{ domain: string; brand: KnownBrandInfo } | null>(null);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [elapsedMs, setElapsedMs] = useState(0);
  const [extraction, setExtraction] = useState<ExtractionResult>(EMPTY_EXTRACTION);
  const [pasteWarning, setPasteWarning] = useState<string | null>(null);
  const [quota, setQuota] = useState<QuotaState | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [lastSubmittedPayload, setLastSubmittedPayload] = useState<string>('');

  const abortRef = useRef<AbortController | null>(null);
  const coldStartTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const turnstileContainerRef = useRef<HTMLDivElement | null>(null);
  const turnstileWidgetIdRef = useRef<string | null>(null);
  const resultsSectionRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const singleInputRef = useRef<HTMLInputElement | null>(null);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const pendingAutoScanRef = useRef<string | null>(null);
  const [hydratedMode, setHydratedMode] = useState<DiagnosticFocus | null>(null);

  const supportsDkim = defaultFocus === 'overview' || defaultFocus === 'email';
  const modeConfig = getToolModeConfig(defaultFocus);
  const isActive =
    results.length > 0 || scanning || inputMode === 'bulk' || Boolean(errorBanner) || Boolean(corporateGate);
  const activeDomainForLinks = results[0]?.domain ?? extraction.valid[0] ?? input.trim();

  // Toggle centered idle hero shell <-> compact active layout scoped to this island's section
  useEffect(() => {
    const shell = rootRef.current?.closest('#dc-hero-shell');
    if (shell) {
      shell.setAttribute('data-active-search', String(isActive));
    }
  }, [isActive]);

  // Hydrate saved state + URL query params + previous scan snapshots
  useEffect(() => {
    setFocus(defaultFocus);
    setStatusFilter('ALL');
    setSearchQuery('');
    setSelectedDomain(null);
    setModalInitialTab(null);
    setErrorBanner(null);

    if (typeof window === 'undefined') return;
    setPreviousResultsByDomain(readPreviousSnapshots());

    const params = new URLSearchParams(window.location.search);
    const preset = params.get('domains') ?? params.get('domain');
    const skipCorporateGate = params.get('owned') === '1' || params.get('inspect') === '1';
    if (preset && preset.trim()) {
      const parts = preset
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const normalized = parts.join('\n');
      if (normalized) {
        setInput(normalized);
        setInputMode(parts.length > 1 ? 'bulk' : 'single');
        setExtraction(extractDomains(normalized, MAX_FREE_DOMAINS));
        setResults([]);
        setScanDurationMs(null);
        setTotalExpected(0);
        const matchedBrand =
          parts.length === 1 && !skipCorporateGate ? lookupKnownBrand(parts[0]!) : null;
        if (matchedBrand) {
          const cleanHost = parts[0]!
            .trim()
            .toLowerCase()
            .replace(/^https?:\/\//, '')
            .split(/[/?#]/)[0]!
            .replace(/:\d+$/, '')
            .replace(/^www\./, '')
            .replace(/\.+$/, '');
          setCorporateGate({ domain: cleanHost, brand: matchedBrand });
          pendingAutoScanRef.current = null;
        } else {
          setCorporateGate(null);
          pendingAutoScanRef.current = normalized;
        }
        setHydratedMode(defaultFocus);
        return;
      }
    }

    // Always open bare tool routes in the centered idle command box (only auto-run via ?domain= / ?domains=)
    setCorporateGate(null);
    setInput('');
    setInputMode('single');
    setExtraction(EMPTY_EXTRACTION);
    setResults([]);
    setScanDurationMs(null);
    setTotalExpected(0);
    setHydratedMode(defaultFocus);
  }, [defaultFocus]);

  // Turnstile setup
  useEffect(() => {
    if (!resolvedSiteKey || !turnstileContainerRef.current) return;

    let cancelled = false;
    const renderWidget = () => {
      if (cancelled || !window.turnstile || !turnstileContainerRef.current) return;
      if (turnstileWidgetIdRef.current) return;
      turnstileWidgetIdRef.current = window.turnstile.render(turnstileContainerRef.current, {
        sitekey: resolvedSiteKey,
        action: 'scan',
        theme: document.documentElement.classList.contains('dark') ? 'dark' : 'light',
        callback: (token: string) => setTurnstileToken(token),
        'expired-callback': () => setTurnstileToken(null),
        'error-callback': () => setTurnstileToken(null),
      });
    };

    if (window.turnstile) {
      renderWidget();
    } else {
      const existingScript = document.querySelector<HTMLScriptElement>(
        'script[src*="challenges.cloudflare.com/turnstile/v0/api.js"]'
      );
      if (existingScript) {
        existingScript.addEventListener('load', renderWidget, { once: true });
      } else {
        const script = document.createElement('script');
        script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        script.async = true;
        script.defer = true;
        script.addEventListener('load', renderWidget, { once: true });
        document.head.appendChild(script);
      }
    }

    return () => {
      cancelled = true;
      if (turnstileWidgetIdRef.current && window.turnstile) {
        try {
          window.turnstile.remove(turnstileWidgetIdRef.current);
        } catch {
          // ignore cleanup errors
        }
        turnstileWidgetIdRef.current = null;
      }
    };
  }, [resolvedSiteKey, isActive]);

  // Cleanup active requests
  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (coldStartTimerRef.current) clearTimeout(coldStartTimerRef.current);
    };
  }, []);

  // Live elapsed timer
  useEffect(() => {
    if (!scanning) {
      setElapsedMs(0);
      return;
    }
    const startedAt = performance.now();
    const interval = setInterval(() => {
      setElapsedMs(Math.round(performance.now() - startedAt));
    }, 100);
    return () => clearInterval(interval);
  }, [scanning]);

  const scrollToResults = useCallback(() => {
    if (!resultsSectionRef.current || typeof window === 'undefined') return;
    const prefersReduced =
      window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    resultsSectionRef.current.scrollIntoView({
      behavior: prefersReduced ? 'auto' : 'smooth',
      block: 'start',
    });
  }, []);

  // Live debounced extraction
  useEffect(() => {
    if (!input) {
      setExtraction(EMPTY_EXTRACTION);
      return;
    }
    const timer = setTimeout(() => {
      setExtraction(extractDomains(input, MAX_FREE_DOMAINS));
    }, 150);
    return () => clearTimeout(timer);
  }, [input]);

  // Hydrate quota on mount
  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const res = await fetch(`${resolvedApiBase}/api/quota`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: controller.signal,
        });
        if (!res.ok) return;
        const data = (await res.json()) as Partial<QuotaState>;
        if (
          data.hour &&
          data.day &&
          typeof data.hour.remaining === 'number' &&
          typeof data.hour.limit === 'number' &&
          typeof data.hour.resetAt === 'number' &&
          typeof data.day.remaining === 'number' &&
          typeof data.day.limit === 'number' &&
          typeof data.day.resetAt === 'number'
        ) {
          setQuota({
            perScanLimit: typeof data.perScanLimit === 'number' ? data.perScanLimit : MAX_FREE_DOMAINS,
            hour: data.hour,
            day: data.day,
          });
          setNowMs(Date.now());
        }
      } catch {
        // silent fallback
      }
    })();
    return () => controller.abort();
  }, [resolvedApiBase]);

  useEffect(() => {
    if (!quota) return;
    if (Math.min(quota.hour.remaining, quota.day.remaining) > 0) return;
    const interval = setInterval(() => setNowMs(Date.now()), 30_000);
    return () => clearInterval(interval);
  }, [quota]);

  const effectiveRemainingQuota = quota
    ? Math.min(quota.hour.remaining, quota.day.remaining)
    : null;
  const quotaExhausted = effectiveRemainingQuota === 0;
  const isUnifiedDailyCap = quota !== null && quota.hour.limit === quota.day.limit;
  const limitingQuotaWindow: 'hour' | 'day' =
    isUnifiedDailyCap || (quota !== null && quota.day.remaining <= quota.hour.remaining)
      ? 'day'
      : 'hour';
  const limitingResetAt =
    quota !== null
      ? limitingQuotaWindow === 'day'
        ? quota.day.resetAt
        : quota.hour.resetAt
      : null;
  const exceedsRemainingQuota =
    effectiveRemainingQuota !== null &&
    effectiveRemainingQuota > 0 &&
    extraction.valid.length > effectiveRemainingQuota;
  const hasCleanupInfo =
    extraction.totalValidFound > 0 &&
    (extraction.duplicatesRemoved > 0 ||
      extraction.ignoredLines.length > 0 ||
      extraction.emailsExtracted > 0 ||
      extraction.overflow.length > 0 ||
      extraction.truncated);
  const canStartScan = !scanning && input.trim().length > 0 && !quotaExhausted;

  // Step 2: Which category is currently being checked (1..4)
  const activeCategoryIndex = useMemo(() => {
    if (!scanning) return -1;
    if (totalExpected > 1 && results.length > 0) {
      return Math.min(
        SCAN_CATEGORIES.length - 1,
        Math.floor((results.length / totalExpected) * SCAN_CATEGORIES.length)
      );
    }
    if (elapsedMs < 900) return 0;
    if (elapsedMs < 1900) return 1;
    if (elapsedMs < 3000) return 2;
    return 3;
  }, [scanning, totalExpected, results.length, elapsedMs]);

  const summary = useMemo(() => {
    let pass = 0;
    let warn = 0;
    let fail = 0;
    let unavailable = 0;
    for (const r of results) {
      const st = getModuleStatusForFocus(r, focus);
      if (st === 'PASS') pass++;
      else if (st === 'WARN') warn++;
      else if (st === 'FAIL') fail++;
      else unavailable++;
    }
    return { pass, warn, fail, unavailable };
  }, [results, focus]);

  const displayedResults = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    const filtered = results.filter((r) => {
      if (statusFilter !== 'ALL') {
        const st = getModuleStatusForFocus(r, focus);
        if (statusFilter === 'UNAVAILABLE') {
          if (st !== 'UNAVAILABLE' && st !== 'NOT_TESTED') return false;
        } else if (st !== statusFilter) {
          return false;
        }
      }
      if (query && !r.domain.toLowerCase().includes(query)) return false;
      return true;
    });

    if (sortBy === 'order' || scanning) {
      return filtered;
    }

    const copy = [...filtered];
    if (sortBy === 'urgent') {
      copy.sort((a, b) => {
        const diff =
          statusUrgencyRank(getModuleStatusForFocus(a, focus)) -
          statusUrgencyRank(getModuleStatusForFocus(b, focus));
        return diff !== 0 ? diff : a.score - b.score;
      });
    } else if (sortBy === 'score_asc') {
      copy.sort((a, b) => a.score - b.score);
    } else if (sortBy === 'score_desc') {
      copy.sort((a, b) => b.score - a.score);
    } else if (sortBy === 'domain') {
      copy.sort((a, b) => a.domain.localeCompare(b.domain));
    }
    return copy;
  }, [results, focus, statusFilter, searchQuery, sortBy, scanning]);

  const selectedResult = useMemo(
    () => (selectedDomain ? results.find((r) => r.domain === selectedDomain) ?? null : null),
    [results, selectedDomain]
  );

  const handleSelectRow = useCallback((row: DomainDiagnosticResult, tab?: DrawerTab) => {
    setModalInitialTab(tab ?? null);
    setSelectedDomain(row.domain);
  }, []);

  const handleCloseModal = useCallback(() => {
    setSelectedDomain(null);
    setModalInitialTab(null);
  }, []);

  const handleStreamEvent = useCallback((event: StreamEvent) => {
    if (event.type === 'meta') {
      setTotalExpected(event.total);
      setInvalidEntries(event.invalid);
      setTruncatedCount(event.truncatedCount);
      if (event.domains.length === 1) {
        setActiveScanLabel(event.domains[0]!);
      } else if (event.domains.length > 1) {
        setActiveScanLabel(`${event.domains.length} domains`);
      }
    } else if (event.type === 'result') {
      setResults((prev) => [...prev, event.data]);
    } else if (event.type === 'error') {
      setErrorBanner(`We could not finish checking ${event.domain}. ${event.message}`);
    } else if (event.type === 'done') {
      setScanDurationMs(event.durationMs);
    }
  }, []);

  function applyCleanInput(domainsToKeep: string[]) {
    const cleaned = domainsToKeep.join('\n');
    setInput(cleaned);
    setExtraction(extractDomains(cleaned, MAX_FREE_DOMAINS));
    setPasteWarning(null);
    setErrorBanner(null);
  }

  function handleSinglePaste(e: ClipboardEvent<HTMLInputElement>) {
    const pasted = e.clipboardData?.getData('text') ?? '';
    if (!pasted) return;
    if (/[\r\n,;]+/.test(pasted.trim())) {
      const check = extractDomains(pasted, MAX_FREE_DOMAINS);
      if (check.totalValidFound > 1) {
        e.preventDefault();
        setInputMode('bulk');
        setInput(pasted);
        setExtraction(check);
        setPasteWarning(null);
        setErrorBanner(null);
      }
    }
  }

  function handleBulkPaste(e: ClipboardEvent<HTMLTextAreaElement>) {
    const files = e.clipboardData?.files;
    if (!files || files.length === 0) {
      setPasteWarning(null);
      return;
    }

    const fileList = Array.from(files);
    const hasBlockedFile = fileList.some((file) => {
      if (file.type.startsWith('image/')) return true;
      const isTextOrCsv =
        file.type === 'text/plain' ||
        file.type === 'text/csv' ||
        /\.(?:txt|csv)$/i.test(file.name);
      return !isTextOrCsv;
    });

    if (hasBlockedFile) {
      e.preventDefault();
      setPasteWarning(
        "Images and binary files aren't supported. Paste domains, URLs, or text lists."
      );
      return;
    }

    const textFile = fileList[0];
    if (!textFile) return;

    e.preventDefault();
    if (textFile.size > MAX_INPUT_CHARS) {
      setPasteWarning(
        'That file is larger than the 50 KB limit. Paste a smaller list of domains.'
      );
      return;
    }

    const targetEl = textareaRef.current;
    const selStart = targetEl?.selectionStart ?? input.length;
    const selEnd = targetEl?.selectionEnd ?? input.length;

    const reader = new FileReader();
    reader.onload = () => {
      const fileText = typeof reader.result === 'string' ? reader.result : '';
      if (!fileText) return;
      setInput((prev) => {
        const before = prev.slice(0, selStart);
        const after = prev.slice(selEnd);
        const prefix = before && !before.endsWith('\n') ? '\n' : '';
        const suffix = after && !after.startsWith('\n') ? '\n' : '';
        const nextVal = `${before}${prefix}${fileText}${suffix}${after}`;
        setExtraction(extractDomains(nextVal, MAX_FREE_DOMAINS));
        return nextVal;
      });
      setPasteWarning(null);
      setErrorBanner(null);
    };
    reader.onerror = () => {
      setPasteWarning('Could not read the pasted file. Try copying and pasting the text directly.');
    };
    reader.readAsText(textFile);
  }

  const startScan = useCallback(
    async (
      overrideInput?: string,
      opts?: { preserveOtherResults?: boolean; bypassCorporateGate?: boolean }
    ) => {
      const rawPayload = overrideInput ?? input;
      const liveExtracted = extractDomains(rawPayload, MAX_FREE_DOMAINS);
      setExtraction(liveExtracted);
      setLastSubmittedPayload(rawPayload);

      if (liveExtracted.valid.length === 0) {
        setCorporateGate(null);
        setErrorBanner(
          'Please enter a valid domain name including its ending (like example.com or mysite.org).'
        );
        return;
      }

      if (liveExtracted.valid.length === 1 && !opts?.bypassCorporateGate) {
        const matchedBrand = lookupKnownBrand(liveExtracted.valid[0]!);
        if (matchedBrand) {
          setCorporateGate({ domain: liveExtracted.valid[0]!, brand: matchedBrand });
          setResults([]);
          setErrorBanner(null);
          return;
        }
      }

      setCorporateGate(null);

      if (quotaExhausted) {
        return;
      }

      if (resolvedSiteKey && !turnstileToken) {
        setErrorBanner('Please complete the quick security check before checking your domain.');
        return;
      }

      // Snapshot existing results for real before/after comparison on re-check
      if (results.length > 0) {
        setPreviousResultsByDomain((prev) => {
          const next = { ...prev };
          for (const r of results) {
            next[r.domain] = r;
          }
          writePreviousSnapshots(next);
          return next;
        });
      }

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setScanning(true);
      setActiveScanLabel(
        liveExtracted.valid.length === 1
          ? liveExtracted.valid[0]!
          : `${liveExtracted.valid.length} domains`
      );
      setColdStartNotice(false);
      setErrorBanner(null);
      setPasteWarning(null);
      setInvalidEntries([]);
      setTruncatedCount(0);
      if (!opts?.preserveOtherResults) {
        setResults([]);
        setSelectedDomain(null);
      }
      setTotalExpected(liveExtracted.valid.length);
      setScanDurationMs(null);
      setStatusFilter('ALL');
      setSearchQuery('');

      if (coldStartTimerRef.current) clearTimeout(coldStartTimerRef.current);
      coldStartTimerRef.current = setTimeout(() => {
        setColdStartNotice(true);
      }, 3_000);

      try {
        const response = await fetch(`${resolvedApiBase}/api/v1/scan`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/x-ndjson',
          },
          body: JSON.stringify({
            domains: rawPayload,
            ...(supportsDkim && dkimSelector.trim() ? { dkimSelector: dkimSelector.trim() } : {}),
            ...(turnstileToken ? { turnstileToken } : {}),
          }),
          signal: controller.signal,
        });

        const updatedQuota = parseQuotaFromHeaders(response.headers);
        if (updatedQuota) {
          setQuota(updatedQuota);
          setNowMs(Date.now());
        }

        if (coldStartTimerRef.current) {
          clearTimeout(coldStartTimerRef.current);
          coldStartTimerRef.current = null;
        }
        setColdStartNotice(false);

        if (!response.ok) {
          let errMessage = 'We could not run your check right now. Please try again in a moment.';
          try {
            const errJson = (await response.json()) as {
              message?: string;
              invalid?: Array<{ input: string; reason: string }>;
            };
            if (errJson.message) errMessage = errJson.message;
            if (Array.isArray(errJson.invalid)) setInvalidEntries(errJson.invalid);
          } catch {
            // ignore parse errors
          }
          setErrorBanner(errMessage);
          setScanning(false);
          return;
        }

        const reader = response.body?.getReader();
        if (!reader) {
          throw new Error('Live results are not supported in this browser.');
        }

        const decoder = new TextDecoder();
        let buffer = '';
        const incomingByDomain = new Map<string, DomainDiagnosticResult>();

        const processEvent = (event: StreamEvent) => {
          if (opts?.preserveOtherResults && event.type === 'result') {
            incomingByDomain.set(event.data.domain, event.data);
            setResults((prev) =>
              prev.map((r) => (r.domain === event.data.domain ? event.data : r))
            );
            return;
          }
          handleStreamEvent(event);
        };

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          let newlineIdx = buffer.indexOf('\n');
          while (newlineIdx !== -1) {
            const line = buffer.slice(0, newlineIdx).trim();
            buffer = buffer.slice(newlineIdx + 1);
            if (line) {
              processEvent(JSON.parse(line) as StreamEvent);
            }
            newlineIdx = buffer.indexOf('\n');
          }
        }

        const tail = buffer.trim();
        if (tail) {
          processEvent(JSON.parse(tail) as StreamEvent);
        }

        if (opts?.preserveOtherResults && incomingByDomain.size === 0 && !errorBanner) {
          // fallback if domain was not already in results
          setErrorBanner('We could not refresh that domain. Please try again.');
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          setErrorBanner('Check stopped before finishing.');
        } else {
          setErrorBanner(
            'We could not reach the diagnostic scanner. Check your connection and try again.'
          );
        }
      } finally {
        if (coldStartTimerRef.current) {
          clearTimeout(coldStartTimerRef.current);
          coldStartTimerRef.current = null;
        }
        setColdStartNotice(false);
        setScanning(false);
        if (turnstileWidgetIdRef.current && window.turnstile) {
          try {
            window.turnstile.reset(turnstileWidgetIdRef.current);
          } catch {
            // ignore reset errors
          }
          setTurnstileToken(null);
        }
      }
    },
    [
      input,
      quotaExhausted,
      resolvedSiteKey,
      turnstileToken,
      results,
      resolvedApiBase,
      supportsDkim,
      dkimSelector,
      handleStreamEvent,
      errorBanner,
    ]
  );

  const handleRecheckDomain = useCallback(
    (domain: string) => {
      const isBulkModal = results.length > 1;
      void startScan(domain, { preserveOtherResults: isBulkModal });
    },
    [results.length, startScan]
  );

  const handleTextareaKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      if (canStartScan) {
        void startScan();
      }
    }
  };

  async function handleCopyMarkdown() {
    if (results.length === 0) return;
    try {
      await navigator.clipboard.writeText(buildMarkdownReport(results));
      setCopiedMarkdown(true);
      setTimeout(() => setCopiedMarkdown(false), 2000);
    } catch {
      setErrorBanner('Could not copy to clipboard. Check your browser permissions.');
    }
  }

  async function handleShareAllLink() {
    if (typeof window === 'undefined' || results.length === 0) return;
    try {
      const url = new URL(window.location.href);
      url.search = '';
      if (results.length === 1) {
        url.searchParams.set('domain', results[0]!.domain);
      } else {
        url.searchParams.set('domains', results.map((r) => r.domain).join(','));
      }
      await navigator.clipboard.writeText(url.toString());
      setCopiedShareAll(true);
      setTimeout(() => setCopiedShareAll(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  }

  // Auto-run diagnostic scan when arriving via ?domain= or ?domains= query param
  useEffect(() => {
    if (hydratedMode !== defaultFocus) return;
    const payload = pendingAutoScanRef.current;
    if (!payload) return;
    if (resolvedSiteKey && !turnstileToken) return;
    pendingAutoScanRef.current = null;
    void startScan(payload);
  }, [hydratedMode, defaultFocus, resolvedSiteKey, turnstileToken, startScan]);

  function handleClear() {
    pendingAutoScanRef.current = null;
    setCorporateGate(null);
    setInput('');
    setExtraction(EMPTY_EXTRACTION);
    setPasteWarning(null);
    setResults([]);
    setSelectedDomain(null);
    setInvalidEntries([]);
    setTruncatedCount(0);
    setErrorBanner(null);
    setScanDurationMs(null);
    setSearchQuery('');
    setStatusFilter('ALL');
    if (typeof window !== 'undefined' && window.location.search) {
      window.history.replaceState(null, '', window.location.pathname);
    }
    if (inputMode === 'single') {
      singleInputRef.current?.focus();
    } else {
      textareaRef.current?.focus();
    }
  }

  function switchInputMode(nextMode: InputMode) {
    setInputMode(nextMode);
    setErrorBanner(null);
    setPasteWarning(null);
    if (nextMode === 'single' && extraction.valid.length > 1) {
      const first = extraction.valid[0]!;
      setInput(first);
      setExtraction(extractDomains(first, MAX_FREE_DOMAINS));
    }
    requestAnimationFrame(() => {
      if (nextMode === 'single') singleInputRef.current?.focus();
      else textareaRef.current?.focus();
    });
  }

  const progressPct =
    totalExpected > 1
      ? Math.min(100, Math.round((results.length / totalExpected) * 100))
      : Math.min(95, (activeCategoryIndex + 1) * 24);

  return (
    <div ref={rootRef} className={isActive ? 'w-full space-y-5' : 'mx-auto w-full max-w-3xl'}>
      {/* ==================================================================
          STEP 1: ENTER DOMAIN
          Idle: centered Neo-Brutalist command box matching /
          Active: compact top bar + horizontal tool strip (or bulk card)
          ================================================================== */}
      {!isActive ? (
        <div>
          <div className="dc-command-box">
            <ToolModePills activeMode={defaultFocus} currentDomain={activeDomainForLinks} />
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (canStartScan) void startScan();
              }}
              noValidate
            >
              <label htmlFor="single-domain-input" className="sr-only">
                {modeConfig.placeholder}
              </label>
              <div className="flex flex-col border-2 border-[#111111] bg-white shadow-[4px_4px_0px_#111111] sm:flex-row dark:border-[#353530] dark:bg-[#1A1A18] dark:shadow-[4px_4px_0px_#000000] dark:focus-within:border-[#B7F52A]">
                <div className="relative min-w-0 flex-1">
                  <input
                    ref={singleInputRef}
                    id="single-domain-input"
                    type="text"
                    inputMode="url"
                    autoComplete="url"
                    autoFocus
                    value={input}
                    onChange={(e) => {
                      setInput(e.target.value);
                      if (errorBanner) setErrorBanner(null);
                    }}
                    onPaste={handleSinglePaste}
                    placeholder={modeConfig.placeholder}
                    spellCheck={false}
                    className="h-14 w-full border-0 bg-transparent px-4 pr-10 font-mono text-base text-[#111111] placeholder:text-[#52524E]/75 focus:outline-none sm:text-lg dark:text-[#F5F4EF] dark:placeholder:text-[#7D7C74]"
                  />
                  {input.length > 0 && (
                    <button
                      type="button"
                      onClick={handleClear}
                      aria-label="Clear domain input"
                      className="absolute right-3 top-1/2 flex h-7 w-7 -translate-y-1/2 cursor-pointer items-center justify-center text-[#52524E] transition-colors hover:text-[#111111] dark:hover:text-[#F5F4EF]"
                    >
                      <X className="h-4 w-4" aria-hidden="true" />
                    </button>
                  )}
                </div>

                <button
                  type="submit"
                  disabled={!canStartScan}
                  className="inline-flex h-14 shrink-0 cursor-pointer items-center justify-center gap-2 border-t-2 border-[#111111] bg-[#B7F52A] px-6 font-display text-sm font-bold text-[#111111] transition-colors hover:bg-[#C6F854] disabled:cursor-not-allowed disabled:opacity-50 sm:border-t-0 sm:border-l-2 sm:text-base dark:border-[#B7F52A]"
                >
                  <span>{ctaLabel}</span>
                  <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
                </button>
              </div>
            </form>
          </div>

          {/* Quiet centered utility line */}
          <div className="mt-3.5 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 text-xs text-[#52524E]">
            <button
              type="button"
              disabled={scanning}
              onClick={() => switchInputMode('bulk')}
              className="inline-flex cursor-pointer items-center gap-1.5 font-medium text-[#111111] underline decoration-dotted underline-offset-4 hover:decoration-solid disabled:opacity-50 dark:text-[#E5E4DE]"
            >
              <Layers className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Bulk check (up to {MAX_FREE_DOMAINS} domains)</span>
            </button>

            {supportsDkim && (
              <button
                type="button"
                aria-expanded={advancedOpen}
                onClick={() => setAdvancedOpen((prev) => !prev)}
                className="inline-flex cursor-pointer items-center gap-1 font-medium text-[#2A2A28] hover:text-[#111111] dark:text-[#D6D5CE] dark:hover:text-[#F5F4EF]"
              >
                <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>DKIM selector</span>
                <ChevronDown
                  className={`h-3.5 w-3.5 shrink-0 transition-transform ${
                    advancedOpen ? 'rotate-180' : ''
                  }`}
                  aria-hidden="true"
                />
              </button>
            )}

            <span className="font-mono text-[11px] tabular-nums">
              {quota
                ? `${effectiveRemainingQuota}/${quota.day.limit} free checks left today`
                : `Free · Up to ${MAX_FREE_DOMAINS} domains`}
            </span>
          </div>

          {/* Collapsible DKIM selector panel */}
          {supportsDkim && advancedOpen && (
            <div className="mt-3 border-2 border-[#111111]/25 bg-white p-3.5 dark:border-[#353530] dark:bg-[#1A1A18]">
              <label
                htmlFor="dkim-selector-input"
                className="block text-xs font-semibold text-[#111111]"
              >
                Optional email signing selector (DKIM)
              </label>
              <div className="mt-1.5 flex flex-col gap-2 sm:flex-row sm:items-center">
                <input
                  id="dkim-selector-input"
                  type="text"
                  value={dkimSelector}
                  onChange={(e) => setDkimSelector(e.target.value)}
                  placeholder="e.g. google, selector1, s1"
                  spellCheck={false}
                  className="h-9 w-full border-2 border-[#111111] bg-[#F7F6F2] px-2.5 font-mono text-xs text-[#111111] sm:w-56 dark:border-[#353530] dark:bg-[#232320] dark:text-[#F5F4EF] dark:focus:border-[#B7F52A]"
                />
                <span className="text-xs text-[#52524E]">
                  Leave blank if you are not sure. We mark DKIM as not tested.
                </span>
              </div>
            </div>
          )}

          {resolvedSiteKey && (
            <div className="mt-3.5 flex justify-center">
              <div ref={turnstileContainerRef} />
            </div>
          )}

          {quota && (quotaExhausted || exceedsRemainingQuota) && (
            <div
              role="status"
              aria-live="polite"
              className={`mt-3.5 flex flex-wrap items-center justify-between gap-2 border-2 border-[#111111] px-3.5 py-2.5 text-xs font-semibold ${
                quotaExhausted ? 'bg-[#C81E1E] text-white' : 'bg-[#FFD026] text-[#111111]'
              }`}
            >
              <span className="inline-flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                {quotaExhausted ? (
                  <span>
                    You have reached today&apos;s free limit ({quota.day.limit}/day). Resets in{' '}
                    {limitingResetAt ? formatResetCountdown(limitingResetAt, nowMs) : 'soon'}.{' '}
                    <a href="/domain-monitoring" className="underline underline-offset-4">
                      View monitoring plans &rarr;
                    </a>
                  </span>
                ) : (
                  <span>
                    You have {effectiveRemainingQuota} free check
                    {effectiveRemainingQuota === 1 ? '' : 's'} left{' '}
                    {limitingQuotaWindow === 'day' ? 'today' : 'this hour'}. Trim your list to
                    continue.
                  </span>
                )}
              </span>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          {inputMode === 'single' ? (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (canStartScan) void startScan();
                }}
                noValidate
                className="flex min-w-0 flex-1 max-w-xl items-center gap-2"
              >
                <label htmlFor="single-domain-input" className="sr-only">
                  {modeConfig.placeholder}
                </label>
                <div className="relative min-w-0 flex-1">
                  <Search
                    className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#52524E]"
                    aria-hidden="true"
                  />
                  <input
                    ref={singleInputRef}
                    id="single-domain-input"
                    type="text"
                    inputMode="url"
                    autoComplete="url"
                    value={input}
                    onChange={(e) => {
                      setInput(e.target.value);
                      if (errorBanner) setErrorBanner(null);
                    }}
                    onPaste={handleSinglePaste}
                    placeholder={modeConfig.placeholder}
                    spellCheck={false}
                    className="h-11 w-full border-2 border-[#111111] bg-white pl-10 pr-9 font-mono text-sm text-[#111111] placeholder:text-[#52524E]/75 focus:outline-none sm:text-base dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#F5F4EF] dark:focus:border-[#B7F52A]"
                  />
                  {input.length > 0 && (
                    <button
                      type="button"
                      onClick={handleClear}
                      aria-label="Clear domain input"
                      className="absolute right-2.5 top-1/2 flex h-7 w-7 -translate-y-1/2 cursor-pointer items-center justify-center text-[#52524E] transition-colors hover:text-[#111111] dark:hover:text-[#F5F4EF]"
                    >
                      <X className="h-4 w-4" aria-hidden="true" />
                    </button>
                  )}
                </div>

                <button
                  type="submit"
                  disabled={!canStartScan}
                  className="brutal-btn brutal-btn-primary h-11 shrink-0 px-4 text-xs sm:text-sm disabled:cursor-not-allowed disabled:opacity-55"
                >
                  {scanning ? (
                    <>
                      <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
                      <span>Checking</span>
                    </>
                  ) : (
                    <span>Check</span>
                  )}
                </button>
              </form>

              <div className="flex flex-wrap items-center gap-2 text-xs text-[#52524E]">
                <button
                  type="button"
                  disabled={scanning}
                  onClick={() => switchInputMode('bulk')}
                  className="inline-flex h-11 cursor-pointer items-center gap-1.5 border-2 border-[#111111] bg-white px-3 text-xs font-bold text-[#111111] transition-colors hover:bg-[#B7F52A] disabled:opacity-50 dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#F5F4EF] dark:hover:bg-[#B7F52A] dark:hover:text-[#111111]"
                >
                  <Layers className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Bulk ({MAX_FREE_DOMAINS})</span>
                </button>

                {supportsDkim && (
                  <button
                    type="button"
                    aria-expanded={advancedOpen}
                    onClick={() => setAdvancedOpen((prev) => !prev)}
                    className="inline-flex h-11 cursor-pointer items-center gap-1 border-2 border-[#111111] bg-white px-3 text-xs font-medium text-[#111111] hover:bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#D6D5CE] dark:hover:bg-[#232320]"
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span className="hidden sm:inline">DKIM</span>
                  </button>
                )}

                {!scanning && (input.length > 0 || results.length > 0) && (
                  <button
                    type="button"
                    onClick={handleClear}
                    className="inline-flex h-11 cursor-pointer items-center gap-1 px-2 text-xs font-medium text-[#52524E] hover:text-[#111111] dark:hover:text-[#F5F4EF]"
                  >
                    <RotateCcw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Clear</span>
                  </button>
                )}

                <span className="hidden font-mono text-[11px] tabular-nums xl:inline">
                  {quota
                    ? `${effectiveRemainingQuota}/${quota.day.limit} left`
                    : `Max ${MAX_FREE_DOMAINS}`}
                </span>
              </div>
            </div>
          ) : (
            <div className="brutal-card p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="bulk-domain-input"
                  className="font-display text-sm font-bold text-[#111111] sm:text-base"
                >
                  Paste up to {MAX_FREE_DOMAINS} domains to check
                </label>
                <div className="flex flex-wrap items-center gap-3">
                  {extraction.totalValidFound > 0 && (
                    <span className="font-mono text-xs font-semibold tabular-nums text-[#2A2A28]">
                      {extraction.valid.length} of {MAX_FREE_DOMAINS} ready
                    </span>
                  )}
                  {!quotaExhausted && extraction.totalValidFound > MAX_FREE_DOMAINS && (
                    <button
                      type="button"
                      onClick={() => applyCleanInput(extraction.valid)}
                      disabled={scanning}
                      className="inline-flex min-h-[30px] cursor-pointer items-center border-2 border-[#111111] bg-[#FFD026] px-2.5 font-mono text-xs font-bold text-[#111111]"
                    >
                      Keep first {MAX_FREE_DOMAINS}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => switchInputMode('single')}
                    disabled={scanning}
                    className="cursor-pointer font-mono text-xs font-semibold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A] hover:text-[#111111]"
                  >
                    Switch to single domain
                  </button>
                </div>
              </div>

              <textarea
                ref={textareaRef}
                id="bulk-domain-input"
                rows={4}
                value={input}
                onChange={(e) => {
                  setInput(e.target.value);
                  if (pasteWarning) setPasteWarning(null);
                }}
                onPaste={handleBulkPaste}
                onKeyDown={handleTextareaKeyDown}
                placeholder={placeholder}
                spellCheck={false}
                className="mt-2.5 w-full resize-y border-2 border-[#111111] bg-[#F7F6F2] px-3.5 py-3 font-mono text-sm leading-relaxed text-[#111111] placeholder:text-[#52524E]/80 transition-colors focus:bg-white dark:border-[#353530] dark:bg-[#232320] dark:text-[#F5F4EF] dark:focus:border-[#B7F52A] dark:focus:bg-[#1A1A18]"
              />

              {pasteWarning && (
                <div
                  role="alert"
                  className="mt-2.5 flex items-center justify-between gap-2.5 border-2 border-[#111111] bg-[#FFD026] px-3 py-2 font-mono text-xs font-semibold text-[#111111]"
                >
                  <span className="inline-flex items-center gap-2">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>{pasteWarning}</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => setPasteWarning(null)}
                    aria-label="Dismiss paste warning"
                    className="shrink-0 cursor-pointer p-0.5"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              )}

              {input.trim().length > 0 && (extraction.totalValidFound === 0 || hasCleanupInfo) && (
                <div
                  role="status"
                  aria-live="polite"
                  className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border border-[#111111]/25 bg-[#F7F6F2] px-3 py-2 font-mono text-[11px] text-[#2A2A28] dark:border-[#353530] dark:bg-[#232320]"
                >
                  <span>
                    {extraction.totalValidFound === 0 ? (
                      <>No valid domains found yet. Include a domain ending like .com or .org.</>
                    ) : (
                      <>
                        Ready: <strong>{extraction.valid.length}</strong>{' '}
                        {extraction.valid.length === 1 ? 'domain' : 'domains'}
                        {extraction.overflow.length > 0 &&
                          ` · ${extraction.overflow.length} over limit`}
                        {extraction.duplicatesRemoved > 0 &&
                          ` · ${extraction.duplicatesRemoved} duplicates removed`}
                        {extraction.emailsExtracted > 0 &&
                          ` · ${extraction.emailsExtracted} from emails`}
                        {extraction.ignoredLines.length > 0 &&
                          ` · ${extraction.ignoredLines.length} lines ignored`}
                      </>
                    )}
                  </span>
                  {extraction.totalValidFound > 0 && (
                    <button
                      type="button"
                      onClick={() => applyCleanInput(extraction.valid)}
                      disabled={scanning}
                      className="inline-flex min-h-[28px] cursor-pointer items-center gap-1 border border-[#111111]/40 bg-white px-2 font-mono text-[10px] font-bold uppercase text-[#111111] hover:bg-[#B7F52A] hover:text-[#111111]"
                    >
                      <Sparkles className="h-3 w-3 shrink-0" aria-hidden="true" />
                      <span>Clean list</span>
                    </button>
                  )}
                </div>
              )}

              <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => void startScan()}
                    disabled={!canStartScan}
                    className="brutal-btn brutal-btn-primary h-11 px-5 text-sm disabled:cursor-not-allowed disabled:opacity-55"
                  >
                    {scanning ? (
                      <>
                        <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
                        <span>
                          {totalExpected > 1 && results.length > 0
                            ? `Checking ${results.length} of ${totalExpected}`
                            : 'Checking...'}
                        </span>
                      </>
                    ) : (
                      <>
                        <span>Check {extraction.valid.length || ''} domains</span>
                        <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
                      </>
                    )}
                  </button>

                  {supportsDkim && (
                    <button
                      type="button"
                      aria-expanded={advancedOpen}
                      onClick={() => setAdvancedOpen((prev) => !prev)}
                      className="inline-flex h-11 cursor-pointer items-center gap-1.5 px-2 text-xs font-medium text-[#2A2A28] hover:text-[#111111]"
                    >
                      <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>DKIM selector</span>
                    </button>
                  )}

                  {!scanning && (input.length > 0 || results.length > 0) && (
                    <button
                      type="button"
                      onClick={handleClear}
                      className="inline-flex h-11 cursor-pointer items-center gap-1 px-2 text-xs font-medium text-[#52524E] hover:text-[#111111]"
                    >
                      <RotateCcw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>Clear</span>
                    </button>
                  )}
                </div>

                <span className="font-mono text-[11px] tabular-nums text-[#52524E]">
                  {quota
                    ? `${effectiveRemainingQuota}/${quota.day.limit} free checks left today`
                    : `Free · Up to ${MAX_FREE_DOMAINS} domains`}
                </span>
              </div>
            </div>
          )}

          {/* Horizontal Tool Strip (shared with /) */}
          <ToolModeStrip activeMode={defaultFocus} currentDomain={activeDomainForLinks} />

          {/* Collapsible DKIM selector panel */}
          {supportsDkim && advancedOpen && (
            <div className="border-2 border-[#111111]/25 bg-white p-3.5 dark:border-[#353530] dark:bg-[#1A1A18]">
              <label
                htmlFor="dkim-selector-input"
                className="block text-xs font-semibold text-[#111111]"
              >
                Optional email signing selector (DKIM)
              </label>
              <div className="mt-1.5 flex flex-col gap-2 sm:flex-row sm:items-center">
                <input
                  id="dkim-selector-input"
                  type="text"
                  value={dkimSelector}
                  onChange={(e) => setDkimSelector(e.target.value)}
                  placeholder="e.g. google, selector1, s1"
                  spellCheck={false}
                  className="h-9 w-full border-2 border-[#111111] bg-[#F7F6F2] px-2.5 font-mono text-xs text-[#111111] sm:w-56 dark:border-[#353530] dark:bg-[#232320] dark:text-[#F5F4EF] dark:focus:border-[#B7F52A]"
                />
                <span className="text-xs text-[#52524E]">
                  Leave blank if you are not sure. We mark DKIM as not tested.
                </span>
              </div>
            </div>
          )}

          {resolvedSiteKey && (
            <div>
              <div ref={turnstileContainerRef} />
            </div>
          )}

          {/* Quota Warning (shown only when exhausted or exceeding budget) */}
          {quota && (quotaExhausted || exceedsRemainingQuota) && (
            <div
              role="status"
              aria-live="polite"
              className={`flex flex-wrap items-center justify-between gap-2 border-2 border-[#111111] px-3.5 py-2.5 text-xs font-semibold ${
                quotaExhausted ? 'bg-[#C81E1E] text-white' : 'bg-[#FFD026] text-[#111111]'
              }`}
            >
              <span className="inline-flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                {quotaExhausted ? (
                  <span>
                    You have reached today&apos;s free limit ({quota.day.limit}/day). Resets in{' '}
                    {limitingResetAt ? formatResetCountdown(limitingResetAt, nowMs) : 'soon'}.{' '}
                    <a href="/domain-monitoring" className="underline underline-offset-4">
                      View monitoring plans &rarr;
                    </a>
                  </span>
                ) : (
                  <span>
                    You have {effectiveRemainingQuota} free check
                    {effectiveRemainingQuota === 1 ? '' : 's'} left{' '}
                    {limitingQuotaWindow === 'day' ? 'today' : 'this hour'}. Trim your list to
                    continue.
                  </span>
                )}
              </span>

              {!quotaExhausted && effectiveRemainingQuota !== null && effectiveRemainingQuota > 0 && (
                <button
                  type="button"
                  onClick={() =>
                    applyCleanInput(extraction.valid.slice(0, effectiveRemainingQuota))
                  }
                  className="min-h-[30px] cursor-pointer border-2 border-[#111111] bg-white px-2.5 text-xs font-bold text-[#111111]"
                >
                  Keep first {effectiveRemainingQuota}
                </button>
              )}
            </div>
          )}

          {/* Cold-start notice */}
          {coldStartNotice && (
            <div
              role="status"
              className="flex items-center gap-2.5 border-2 border-[#111111] bg-[#FFD026] p-3 text-xs font-semibold text-[#111111]"
            >
              <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
              <span>
                Waking up the scanner. Your first check may take 30 to 50 seconds. It is still
                running.
              </span>
            </div>
          )}

          {/* Error / Failed Scan Card */}
          {errorBanner && !scanning && (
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
                  <div className="font-semibold">Check could not complete</div>
                  <p className="mt-0.5 text-xs text-[#2A2A28] sm:text-sm">{errorBanner}</p>
                </div>
              </div>
              {lastSubmittedPayload.trim() && (
                <button
                  type="button"
                  onClick={() => void startScan(lastSubmittedPayload)}
                  className="brutal-btn brutal-btn-secondary min-h-[38px] shrink-0 px-3.5 text-xs"
                >
                  <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Try again</span>
                </button>
              )}
            </div>
          )}

          {(truncatedCount > 0 || invalidEntries.length > 0) && (
            <div className="border border-[#111111]/30 bg-[#F7F6F2] p-3 text-xs text-[#2A2A28] dark:border-[#353530] dark:bg-[#232320]">
              {truncatedCount > 0 && (
                <div>
                  Checked the first {MAX_FREE_DOMAINS} domains and skipped{' '}
                  <strong>{truncatedCount}</strong> extra.{' '}
                  <a
                    href="/domain-monitoring"
                    className="font-semibold text-[#111111] underline underline-offset-4"
                  >
                    Check up to 150 domains with monitoring plans &rarr;
                  </a>
                </div>
              )}
              {invalidEntries.length > 0 && (
                <div className="mt-1">
                  Skipped {invalidEntries.length} invalid entr
                  {invalidEntries.length === 1 ? 'y' : 'ies'}:{' '}
                  {invalidEntries
                    .slice(0, 5)
                    .map((e) => `${e.input} (${e.reason})`)
                    .join(', ')}
                </div>
              )}
            </div>
          )}

          {/* Quick Jump Banner After Bulk Scan Completes */}
          {!scanning && results.length > 1 && !errorBanner && (
            <div
              role="status"
              aria-live="polite"
              className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#2A2A28]"
            >
              <span className="inline-flex items-center gap-2 font-medium text-[#111111]">
                <CheckCircle2
                  className="h-4 w-4 shrink-0 text-[#3F7A00] dark:text-[#B7F52A]"
                  aria-hidden="true"
                />
                <span>
                  Finished checking {results.length} domain{results.length === 1 ? '' : 's'}
                  {(() => {
                    const dur = scanDurationMs ?? results[0]?.durationMs ?? null;
                    if (dur === null) return '';
                    return dur < 50 ? ' in <0.1s' : ` in ${(dur / 1000).toFixed(1)}s`;
                  })()}
                </span>
              </span>
              <button
                type="button"
                onClick={scrollToResults}
                className="inline-flex cursor-pointer items-center gap-1 font-mono text-[11px] font-bold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A] hover:text-[#111111]"
              >
                <span>Jump to results</span>
                <ArrowDown className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              </button>
            </div>
          )}
        </div>
      )}

      {/* ==================================================================
          RESULTS CONTAINER
          ================================================================== */}
      <div
        ref={resultsSectionRef}
        className={isActive ? 'scroll-mt-24 space-y-5' : 'hidden'}
      >
        {/* CORPORATE DOMAIN GATE */}
        {corporateGate && !scanning && (
          <section
            aria-label={`Corporate domain notice for ${corporateGate.domain}`}
            className="brutal-card results-reveal-enter space-y-4 border-l-[6px] border-l-[#111111] p-5 sm:p-6 dark:border-l-[#B7F52A]"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="brutal-badge gap-1 border-[#111111] bg-[#111111] text-[#F7F6F2] dark:border-[#4A4A43] dark:bg-[#232320] dark:text-[#F5F4EF]">
                <Building2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                <span>ESTABLISHED CORPORATE DOMAIN</span>
              </span>
              <span className="font-mono text-[11px] uppercase tracking-wider text-[#52524E]">
                {corporateGate.brand.category}
              </span>
            </div>

            <div className="space-y-1.5">
              <h2 className="font-display text-2xl font-bold leading-tight tracking-tight text-[#111111] sm:text-3xl dark:text-[#F5F4EF]">
                {corporateGate.domain} belongs to {corporateGate.brand.brand}.
              </h2>
              <p className="max-w-2xl text-sm leading-relaxed text-[#2A2A28] dark:text-[#D6D5CE]">
                Domain health checks are designed to troubleshoot websites and email settings you
                control. Because {corporateGate.domain} is an established{' '}
                {corporateGate.brand.brand} website, you are unlikely to be its owner and cannot
                apply configuration fixes here.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-1">
              <button
                type="button"
                onClick={handleClear}
                className="brutal-btn brutal-btn-primary h-10 px-4 text-xs"
              >
                <span>Check your own domain</span>
              </button>
              <a
                href={`/domain-research?domain=${encodeURIComponent(corporateGate.domain)}`}
                className="brutal-btn brutal-btn-secondary h-10 px-4 text-xs"
              >
                <span>Check History</span>
              </a>
              <button
                type="button"
                onClick={() =>
                  void startScan(corporateGate.domain, { bypassCorporateGate: true })
                }
                className="cursor-pointer px-2 py-2 font-mono text-xs font-semibold text-[#52524E] underline underline-offset-4 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#B7F52A]"
              >
                Inspect public technical records anyway
              </button>
            </div>
          </section>
        )}

        {/* STEP 2: LIVE CATEGORY PROGRESS CARD */}
        {scanning && (
          <div
            role="status"
            aria-live="polite"
            className="brutal-card results-reveal-enter border-l-[6px] border-l-[#D49B00] p-5 sm:p-6 dark:border-l-[#F5C423]"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <Loader2
                  className="h-5 w-5 shrink-0 animate-spin text-[#111111] dark:text-[#B7F52A]"
                  aria-hidden="true"
                />
                <div>
                  <h2 className="font-display text-lg font-bold leading-tight text-[#111111] sm:text-xl">
                    {totalExpected > 1
                      ? `Checking ${results.length} of ${totalExpected} domains...`
                      : `Checking ${activeScanLabel || 'your domain'}...`}
                  </h2>
                  <p className="mt-0.5 text-xs text-[#52524E]">
                    Currently checking:{' '}
                    <strong className="text-[#111111]">
                      {SCAN_CATEGORIES[Math.max(0, activeCategoryIndex)]!.label}
                    </strong>{' '}
                    &middot; <span className="tabular-nums">{(elapsedMs / 1000).toFixed(1)}s</span>
                  </p>
                </div>
              </div>

              <button
                type="button"
                onClick={() => abortRef.current?.abort()}
                className="brutal-btn brutal-btn-secondary min-h-[38px] px-3.5 text-xs"
              >
                <Square className="h-3 w-3 shrink-0 fill-current" aria-hidden="true" />
                <span>Stop</span>
              </button>
            </div>

            {/* Progress bar */}
            <div className="mt-4 h-2.5 w-full border-2 border-[#111111] bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#232320]">
              <div
                className="h-full bg-[#B7F52A] transition-all duration-300 dark:bg-[#B7F52A]"
                style={{ width: `${Math.max(progressPct, 10)}%` }}
              />
            </div>

            {/* 4 Plain-English Category Steps */}
            <ol className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {SCAN_CATEGORIES.map((cat, idx) => {
                const isDone = idx < activeCategoryIndex;
                const isActiveStep = idx === activeCategoryIndex;
                return (
                  <li
                    key={cat.label}
                    className={`flex items-start gap-2 border px-3 py-2.5 text-xs ${
                      isActiveStep
                        ? 'border-2 border-[#111111] bg-[#FFD026]/20 font-semibold text-[#111111] dark:border-[#B7F52A] dark:bg-[#B7F52A]/14'
                        : isDone
                          ? 'border-[#111111]/25 bg-[#B7F52A]/25 text-[#111111] dark:border-[#B7F52A]/40 dark:bg-[#B7F52A]/10'
                          : 'border-[#111111]/15 bg-[#F7F6F2] text-[#52524E] dark:border-[#353530] dark:bg-[#232320]'
                    }`}
                  >
                    {isDone ? (
                      <CheckCircle2
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#3F7A00] dark:text-[#B7F52A]"
                        aria-hidden="true"
                      />
                    ) : isActiveStep ? (
                      <Loader2
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin"
                        aria-hidden="true"
                      />
                    ) : (
                      <span
                        aria-hidden="true"
                        className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-[#52524E]/40"
                      />
                    )}
                    <div className="min-w-0">
                      <div className="leading-snug">{cat.label}</div>
                      {isActiveStep && (
                        <div className="mt-0.5 text-[11px] font-normal text-[#52524E]">
                          {cat.detail}
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>
          </div>
        )}

        {/* SINGLE-DOMAIN REPORT */}
        {results.length === 1 && !scanning && (() => {
          const singleBrand = lookupKnownBrand(results[0]!.domain);
          return (
          <div className="results-reveal-enter space-y-4">
            {focus === 'overview' ? (
              <DomainHealthReport
                result={results[0]!}
                previousResult={previousResultsByDomain[results[0]!.domain] ?? null}
                isScanning={scanning}
                onRecheck={handleRecheckDomain}
                onDownloadCsv={() => downloadCsvReport(results)}
                onTogglePdf={() => setPdfPanelOpen((prev) => !prev)}
                pdfPanelOpen={pdfPanelOpen}
                brandContext={singleBrand}
              />
            ) : (
              <>
                {singleBrand && (
                  <div className="flex items-start gap-3 border-2 border-[#111111] border-l-[6px] border-l-[#111111] bg-white px-4 py-3 text-xs sm:text-sm dark:border-[#353530] dark:border-l-[#B7F52A] dark:bg-[#1A1A18]">
                    <Building2
                      className="mt-0.5 h-4 w-4 shrink-0 text-[#111111] dark:text-[#B7F52A]"
                      aria-hidden="true"
                    />
                    <span className="text-[#2A2A28] dark:text-[#D6D5CE]">
                      <strong className="font-semibold text-[#111111] dark:text-[#F5F4EF]">
                        Public lookup for {results[0]!.domain} ({singleBrand.brand}).
                      </strong>{' '}
                      Showing publicly visible records for reference only.
                    </span>
                  </div>
                )}
                <FocusedSingleReport
                  result={results[0]!}
                  previousResult={previousResultsByDomain[results[0]!.domain] ?? null}
                  isScanning={scanning}
                  focus={focus}
                  copiedMarkdown={copiedMarkdown}
                  pdfPanelOpen={pdfPanelOpen}
                  onRecheck={handleRecheckDomain}
                  onTogglePdf={() => setPdfPanelOpen((prev) => !prev)}
                  onDownloadCsv={() => downloadCsvReport(results)}
                  onCopySummary={handleCopyMarkdown}
                  onOpenReport={handleSelectRow}
                />
              </>
            )}

            {pdfPanelOpen && (
              <div className="brutal-card bg-[#F7F6F2] p-4 sm:p-5 dark:bg-[#232320]">
                <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
                  <div className="grid flex-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label
                        htmlFor="pdf-agency-name-single"
                        className="block text-xs font-semibold text-[#111111]"
                      >
                        Prepared by (optional name or agency)
                      </label>
                      <input
                        id="pdf-agency-name-single"
                        type="text"
                        value={agencyName}
                        onChange={(e) => setAgencyName(e.target.value)}
                        placeholder="Your name or team"
                        className="mt-1 h-10 w-full border-2 border-[#111111] bg-white px-3 text-xs text-[#111111]"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="pdf-agency-contact-single"
                        className="block text-xs font-semibold text-[#111111]"
                      >
                        Contact email or website (optional)
                      </label>
                      <input
                        id="pdf-agency-contact-single"
                        type="text"
                        value={agencyContact}
                        onChange={(e) => setAgencyContact(e.target.value)}
                        placeholder="Contact email or URL"
                        className="mt-1 h-10 w-full border-2 border-[#111111] bg-white px-3 text-xs text-[#111111]"
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => printAuditPdfReport(results, { agencyName, agencyContact })}
                      className="brutal-btn brutal-btn-primary h-10 px-4 text-xs"
                    >
                      <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>Print / Save PDF</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setPdfPanelOpen(false)}
                      className="brutal-btn brutal-btn-secondary h-10 px-3.5 text-xs"
                    >
                      Close
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
          );
        })()}

        {/* BULK RESULTS (2+ domains) */}
        {results.length > 1 && (
          <div className="results-reveal-enter space-y-4">
            {/* Bulk Filter Summary Cards */}
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <button
                type="button"
                aria-pressed={statusFilter === 'ALL'}
                onClick={() => setStatusFilter('ALL')}
                className={`cursor-pointer border-2 border-[#111111] p-3.5 text-left transition-colors ${
                  statusFilter === 'ALL'
                    ? 'bg-[#111111] text-white shadow-[3px_3px_0px_#B7F52A] dark:border-[#B7F52A]'
                    : 'bg-white text-[#111111] hover:bg-[#F7F6F2]'
                }`}
              >
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider opacity-80">
                  All checked
                </div>
                <div className="mt-1 font-display text-2xl font-bold tabular-nums">
                  {results.length}
                </div>
              </button>

              <button
                type="button"
                aria-pressed={statusFilter === 'FAIL'}
                onClick={() => setStatusFilter('FAIL')}
                className={`cursor-pointer border-2 border-[#111111] p-3.5 text-left transition-colors ${
                  statusFilter === 'FAIL'
                    ? 'bg-[#C81E1E] text-white shadow-[3px_3px_0px_#111111]'
                    : 'bg-white text-[#111111] hover:bg-[#C81E1E]/10'
                }`}
              >
                <div className="flex items-center gap-1 font-mono text-[10px] font-semibold uppercase tracking-wider opacity-85">
                  <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Critical</span>
                </div>
                <div className="mt-1 font-display text-2xl font-bold tabular-nums">
                  {summary.fail}
                </div>
              </button>

              <button
                type="button"
                aria-pressed={statusFilter === 'WARN'}
                onClick={() => setStatusFilter('WARN')}
                className={`cursor-pointer border-2 border-[#111111] p-3.5 text-left transition-colors ${
                  statusFilter === 'WARN'
                    ? 'bg-[#FFD026] text-[#111111] shadow-[3px_3px_0px_#111111]'
                    : 'bg-white text-[#111111] hover:bg-[#FFD026]/20'
                }`}
              >
                <div className="flex items-center gap-1 font-mono text-[10px] font-semibold uppercase tracking-wider opacity-85">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Warnings</span>
                </div>
                <div className="mt-1 font-display text-2xl font-bold tabular-nums">
                  {summary.warn}
                </div>
              </button>

              <button
                type="button"
                aria-pressed={statusFilter === 'PASS'}
                onClick={() => setStatusFilter('PASS')}
                className={`cursor-pointer border-2 border-[#111111] p-3.5 text-left transition-colors ${
                  statusFilter === 'PASS'
                    ? 'bg-[#B7F52A] text-[#111111] shadow-[3px_3px_0px_#111111] dark:bg-[#B7F52A] dark:text-[#111111]'
                    : 'bg-white text-[#111111] hover:bg-[#B7F52A]/25'
                }`}
              >
                <div className="flex items-center gap-1 font-mono text-[10px] font-semibold uppercase tracking-wider opacity-85">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Healthy</span>
                </div>
                <div className="mt-1 font-display text-2xl font-bold tabular-nums">
                  {summary.pass}
                </div>
              </button>
            </div>

            {/* Bulk List Container */}
            <div className="brutal-card overflow-hidden">
              {/* View & Export Toolbar */}
              <div className="flex flex-col gap-3 border-b-2 border-[#111111] bg-[#F7F6F2] p-4 lg:flex-row lg:items-center lg:justify-between dark:border-[#353530] dark:bg-[#232320]">
                <div
                  className="flex flex-wrap items-center gap-1.5"
                  role="tablist"
                  aria-label="Bulk result view"
                >
                  {FOCUS_TABS.map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={focus === tab.id}
                      onClick={() => setFocus(tab.id)}
                      className={`inline-flex min-h-[34px] cursor-pointer items-center justify-center border-2 border-[#111111] px-3 font-mono text-xs font-semibold leading-none transition-colors ${
                        focus === tab.id
                          ? 'bg-[#111111] text-[#B7F52A] dark:border-[#B7F52A]'
                          : 'bg-white text-[#111111] hover:bg-[#B7F52A]/35'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={scanning}
                    onClick={() => void startScan(results.map((r) => r.domain).join('\n'))}
                    className="brutal-btn brutal-btn-secondary min-h-[36px] px-3 text-xs"
                  >
                    <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Run again</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleShareAllLink()}
                    className="brutal-btn brutal-btn-secondary min-h-[36px] px-3 text-xs"
                  >
                    {copiedShareAll ? (
                      <>
                        <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Link copied</span>
                      </>
                    ) : (
                      <>
                        <Share2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Share</span>
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => setPdfPanelOpen((prev) => !prev)}
                    className="brutal-btn brutal-btn-dark min-h-[36px] px-3 text-xs"
                  >
                    <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadCsvReport(results)}
                    className="brutal-btn brutal-btn-secondary min-h-[36px] px-3 text-xs"
                  >
                    <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>CSV</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleCopyMarkdown}
                    className="brutal-btn brutal-btn-primary min-h-[36px] px-3 text-xs"
                  >
                    {copiedMarkdown ? (
                      <>
                        <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Copy summary</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              {pdfPanelOpen && (
                <div className="border-b-2 border-[#111111] bg-[#B7F52A]/15 px-4 py-4">
                  <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
                    <div className="grid flex-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label
                          htmlFor="pdf-agency-name"
                          className="block text-xs font-semibold text-[#111111]"
                        >
                          Prepared by (optional)
                        </label>
                        <input
                          id="pdf-agency-name"
                          type="text"
                          value={agencyName}
                          onChange={(e) => setAgencyName(e.target.value)}
                          placeholder="Your name or team"
                          className="mt-1 h-9 w-full border-2 border-[#111111] bg-white px-2.5 text-xs text-[#111111]"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor="pdf-agency-contact"
                          className="block text-xs font-semibold text-[#111111]"
                        >
                          Contact info (optional)
                        </label>
                        <input
                          id="pdf-agency-contact"
                          type="text"
                          value={agencyContact}
                          onChange={(e) => setAgencyContact(e.target.value)}
                          placeholder="Contact email or URL"
                          className="mt-1 h-9 w-full border-2 border-[#111111] bg-white px-2.5 text-xs text-[#111111]"
                        />
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => printAuditPdfReport(results, { agencyName, agencyContact })}
                        className="brutal-btn brutal-btn-primary h-9 px-4 text-xs"
                      >
                        <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Print / Save PDF</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setPdfPanelOpen(false)}
                        className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                      >
                        Close
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* Search & Sort Bar */}
              <div className="flex flex-col gap-2.5 border-b border-[#111111]/15 bg-white px-4 py-3 sm:flex-row sm:items-center sm:justify-between dark:bg-[#1A1A18]">
                <div className="text-xs text-[#52524E]">
                  Showing <strong className="text-[#111111]">{displayedResults.length}</strong> of{' '}
                  <strong className="text-[#111111]">{results.length}</strong> domains
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  <div className="relative flex-1 sm:w-52 sm:flex-none">
                    <Search
                      className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#52524E]"
                      aria-hidden="true"
                    />
                    <label className="sr-only" htmlFor="results-domain-search">
                      Filter domains
                    </label>
                    <input
                      id="results-domain-search"
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Find a domain..."
                      className="h-9 w-full border-2 border-[#111111] bg-[#F7F6F2] pl-8 pr-2.5 text-xs text-[#111111] focus:bg-white"
                    />
                  </div>

                  <div className="flex items-center gap-1.5">
                    <ArrowUpDown className="h-3.5 w-3.5 shrink-0 text-[#52524E]" aria-hidden="true" />
                    <label className="sr-only" htmlFor="results-sort-select">
                      Sort domains
                    </label>
                    <select
                      id="results-sort-select"
                      value={sortBy}
                      onChange={(e) => setSortBy(e.target.value as SortMode)}
                      className="h-9 border-2 border-[#111111] bg-[#F7F6F2] px-2.5 text-xs font-semibold text-[#111111]"
                    >
                      <option value="urgent">Most urgent first</option>
                      <option value="score_asc">Score: Low to high</option>
                      <option value="score_desc">Score: High to low</option>
                      <option value="domain">Domain A to Z</option>
                      <option value="order">Scan order</option>
                    </select>
                  </div>
                </div>
              </div>

              {/* Default Overview: Clean Card List (No dense developer table!) */}
              {focus === 'overview' ? (
                <div>
                  {displayedResults.length > 0 ? (
                    displayedResults.map((row) => (
                      <BulkSummaryCardRow
                        key={row.domain}
                        row={row}
                        onSelect={handleSelectRow}
                      />
                    ))
                  ) : (
                    <div className="px-4 py-8 text-center text-sm text-[#52524E]">
                      No domains match your filter.{' '}
                      <button
                        type="button"
                        onClick={() => {
                          setStatusFilter('ALL');
                          setSearchQuery('');
                        }}
                        className="cursor-pointer font-semibold text-[#111111] underline"
                      >
                        Show all domains
                      </button>
                    </div>
                  )}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left">
                    <thead>
                      <tr className="border-b-2 border-[#111111] bg-[#111111] font-mono text-[11px] uppercase tracking-wider text-[#F7F6F2]">
                        <th className="px-4 py-3">Domain</th>
                        <th className="px-3 py-3">Status</th>
                        {focus === 'dns' && (
                          <>
                            <th className="px-3 py-3">Details</th>
                            <th className="px-3 py-3">Backup NS</th>
                          </>
                        )}
                        {focus === 'ssl' && (
                          <>
                            <th className="px-3 py-3">Certificate</th>
                            <th className="px-3 py-3">Protocol</th>
                          </>
                        )}
                        {focus === 'email' && (
                          <>
                            <th className="px-3 py-3">SPF / DMARC</th>
                            <th className="px-3 py-3">DKIM</th>
                          </>
                        )}
                        {focus === 'rdns' && (
                          <>
                            <th className="px-3 py-3">Server IP</th>
                            <th className="px-3 py-3">Reverse name</th>
                          </>
                        )}
                        {focus === 'redirect' && (
                          <>
                            <th className="px-3 py-3">Redirect</th>
                            <th className="px-3 py-3">Destination</th>
                          </>
                        )}
                        <th className="px-4 py-3 text-right">Report</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#111111]/15">
                      {displayedResults.map((row) => (
                        <SpecializedResultRow
                          key={row.domain}
                          row={row}
                          focus={focus}
                          onSelect={handleSelectRow}
                        />
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Monitoring Waitlist Bar (hidden on idle hero so nothing peeks above the fold) */}
      {isActive && (
        <WaitlistBar webhookUrl={resolvedWebhook} source={`scanner-${defaultFocus}`} compact />
      )}

      {/* Full Report Modal Overlay (for bulk items or deep jumps) */}
      <ResultDrawer
        result={selectedResult}
        allResults={displayedResults}
        previousResult={
          selectedResult ? previousResultsByDomain[selectedResult.domain] ?? null : null
        }
        isScanning={scanning}
        initialTab={modalInitialTab ?? focusToDrawerTab(focus)}
        openTechnical={modalInitialTab !== null}
        onRecheck={handleRecheckDomain}
        onSelectResult={handleSelectRow}
        onClose={handleCloseModal}
      />
    </div>
  );
}
