import {
  memo,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  ArrowUpDown,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileText,
  Globe,
  Loader2,
  Play,
  RotateCcw,
  Search,
  Square,
} from 'lucide-react';
import type {
  CheckStatus,
  DiagnosticFocus,
  DomainDiagnosticResult,
  StreamEvent,
} from '../../types/diagnostics';
import { buildMarkdownReport, downloadCsvReport } from './exporters';
import { printAuditPdfReport } from './pdfReport';
import { buildDomainActionPlan } from './remediation';
import { ResultDrawer, type DrawerTab } from './ResultDrawer';
import { StatusPill } from './StatusPill';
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

interface PersistedScanState {
  input: string;
  results: DomainDiagnosticResult[];
  scanDurationMs: number | null;
  totalExpected: number;
}

const MAX_FREE_DOMAINS = 10;
const SESSION_STORAGE_KEY = 'dc_scan_state_v1';
const DEFAULT_SAMPLES = ['cloudflare.com', 'github.com', 'example.com'];

const FOCUS_TABS: ReadonlyArray<{ id: DiagnosticFocus; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'dns', label: 'DNS & Mail' },
  { id: 'ssl', label: 'SSL Certificate' },
  { id: 'email', label: 'Email Safety' },
  { id: 'rdns', label: 'Reverse DNS' },
  { id: 'redirect', label: 'Redirects' },
];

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
    case 'INFO':
      return 3;
    case 'PASS':
    default:
      return 4;
  }
}

function countInputDomains(raw: string): number {
  const tokens = raw
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  return new Set(tokens.map((t) => t.toLowerCase())).size;
}

function readPersistedState(): PersistedScanState | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PersistedScanState>;
    if (typeof parsed.input === 'string' && Array.isArray(parsed.results)) {
      return {
        input: parsed.input,
        results: parsed.results,
        scanDurationMs: typeof parsed.scanDurationMs === 'number' ? parsed.scanDurationMs : null,
        totalExpected: typeof parsed.totalExpected === 'number' ? parsed.totalExpected : parsed.results.length,
      };
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

function writePersistedState(state: PersistedScanState | null): void {
  if (typeof window === 'undefined') return;
  try {
    if (!state || (state.results.length === 0 && !state.input.trim())) {
      window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
      return;
    }
    window.sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // ignore storage quota errors
  }
}

function formatDaysHuman(days: number | null): string {
  if (days === null) return 'Hidden';
  if (days <= 0) return 'Expired';
  if (days >= 365) {
    const yrs = (days / 365.25).toFixed(1).replace(/\.0$/, '');
    return `${yrs} yrs left`;
  }
  return `${days}d left`;
}

function formatHopsHuman(hopCount: number, upgradesToHttps: boolean, loopDetected: boolean): string {
  if (loopDetected) return 'Redirect loop';
  const hopWord = hopCount === 1 ? 'hop' : 'hops';
  return upgradesToHttps ? `${hopCount} ${hopWord} to HTTPS` : `${hopCount} ${hopWord} (HTTP)`;
}

/**
 * Unified Single-Website Report Card:
 * Replaces the redundant 1-row table + duplicate filter strip when checking 1 domain.
 * Shows the verdict, top issues, clean 6-check status grid, and direct export/report actions.
 */
const SingleSiteReport = memo(function SingleSiteReport({
  result,
  copiedMarkdown,
  pdfPanelOpen,
  onTogglePdf,
  onDownloadCsv,
  onCopySummary,
  onOpenReport,
}: {
  result: DomainDiagnosticResult;
  copiedMarkdown: boolean;
  pdfPanelOpen: boolean;
  onTogglePdf: () => void;
  onDownloadCsv: () => void;
  onCopySummary: () => void;
  onOpenReport: (row: DomainDiagnosticResult, tab?: DrawerTab) => void;
}) {
  const plan = useMemo(() => buildDomainActionPlan(result), [result]);
  const topProblems = useMemo(
    () => [...plan.criticalItems, ...plan.warningItems].slice(0, 4),
    [plan]
  );

  const borderAccent =
    plan.criticalCount > 0
      ? 'border-l-[6px] border-l-[#FF4D4D]'
      : plan.warningCount > 0
        ? 'border-l-[6px] border-l-[#FFD026]'
        : 'border-l-[6px] border-l-[#B7F52A]';

  const checkCards: ReadonlyArray<{
    label: string;
    status: CheckStatus;
    detail: string;
    tab: DrawerTab;
  }> = [
    {
      label: 'DNS & Mail',
      status: result.dns.status,
      detail: result.dns.mailProvider ?? result.dns.a[0] ?? 'No server IP',
      tab: 'dns',
    },
    {
      label: 'Email Safety',
      status: result.emailAuth.status,
      detail: `SPF ${result.emailAuth.spf.lookupCount}/10, DMARC ${result.emailAuth.dmarc.policy === 'none' ? 'monitor only' : result.emailAuth.dmarc.policy}`,
      tab: 'email',
    },
    {
      label: 'SSL Certificate',
      status: result.ssl.status,
      detail:
        result.ssl.daysRemaining !== null
          ? `${result.ssl.daysRemaining} days left (${result.ssl.protocol ?? 'HTTPS'})`
          : (result.ssl.errorCode ?? 'Unavailable'),
      tab: 'ssl',
    },
    {
      label: 'Safety & Blacklists',
      status: result.security.status,
      detail:
        result.security.dnsbl && result.security.dnsbl.hits.length > 0
          ? 'Mail IP blacklisted'
          : result.security.threatIntel.listed
            ? 'Flagged on threat list'
            : result.security.httpHeaders && result.security.httpHeaders.missing.length > 0
              ? `Clean, ${result.security.httpHeaders.missing.length} ${result.security.httpHeaders.missing.length === 1 ? 'header' : 'headers'} missing`
              : 'Clean reputation',
      tab: 'security',
    },
    {
      label: 'Domain Renewal',
      status: result.rdap.status,
      detail: formatDaysHuman(result.rdap.daysUntilExpiry),
      tab: 'rdap',
    },
    {
      label: 'HTTPS Redirects',
      status: result.redirect.status,
      detail: formatHopsHuman(
        result.redirect.hopCount,
        result.redirect.upgradesToHttps,
        result.redirect.loopDetected
      ),
      tab: 'redirect',
    },
  ];

  return (
    <div className={`brutal-card overflow-hidden ${borderAccent}`}>
      {/* Header & Verdict */}
      <div className="p-5 sm:p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill status={result.overallStatus} />
              <span className="inline-flex h-6 items-center border-2 border-[#111111] bg-[#F7F6F2] px-2 font-mono text-xs font-bold leading-none tabular-nums">
                SCORE {result.score}/100
              </span>
              <span className="font-mono text-xs font-bold text-[#111111]">{result.domain}</span>
              <span className="font-mono text-[11px] text-[#52524E]">
                ({(result.durationMs / 1000).toFixed(2)}s)
              </span>
            </div>

            <h2 className="mt-2.5 text-xl font-bold leading-snug text-[#111111] sm:text-2xl">
              {plan.headline}
            </h2>
            <p className="mt-1 text-sm leading-relaxed text-[#2A2A28]">{plan.summary}</p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onOpenReport(result)}
              className="brutal-btn brutal-btn-primary h-10 px-4 text-xs uppercase tracking-wide"
            >
              <span>{topProblems.length > 0 ? 'Open Report & Fixes' : 'Open Full Report'}</span>
              <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Top Findings List */}
        {topProblems.length > 0 ? (
          <ul className="mt-4 space-y-2 border-t-2 border-[#111111]/10 pt-4">
            {topProblems.map((item) => (
              <li key={item.id} className="flex items-start gap-2.5 text-sm">
                {item.severity === 'FAIL' ? (
                  <AlertCircle
                    className="mt-0.5 h-4 w-4 shrink-0 text-[#FF4D4D]"
                    aria-hidden="true"
                  />
                ) : (
                  <AlertTriangle
                    className="mt-0.5 h-4 w-4 shrink-0 text-[#B8860B]"
                    aria-hidden="true"
                  />
                )}
                <span className="min-w-0 leading-snug text-[#111111]">
                  <strong>{item.category}:</strong> {item.title}
                </span>
              </li>
            ))}
          </ul>
        ) : (
          result.overallStatus === 'PASS' && (
            <div className="mt-4 flex items-center gap-2 border-t-2 border-[#111111]/10 pt-4 text-sm font-medium text-[#111111]">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-[#111111]" aria-hidden="true" />
              <span>All 6 checks passed with no critical issues or warnings.</span>
            </div>
          )
        )}

        {/* Clean 6-Check Summary Grid (Click Any Card to Open Report) */}
        <div className="mt-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {checkCards.map((card) => (
            <button
              key={card.label}
              type="button"
              onClick={() => onOpenReport(result, card.tab)}
              className="flex cursor-pointer flex-col justify-between border-2 border-[#111111] bg-[#F7F6F2] p-3 text-left transition-colors hover:bg-white"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#111111]">
                  {card.label}
                </span>
                <StatusPill status={card.status} />
              </div>
              <div className="mt-2 truncate font-mono text-xs text-[#52524E]">{card.detail}</div>
            </button>
          ))}
        </div>
      </div>

      {/* Clean Single Export Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t-2 border-[#111111] bg-[#F7F6F2] px-5 py-3">
        <span className="font-mono text-[11px] text-[#52524E]">
          Click any check above for step-by-step fixes and technical records.
        </span>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onTogglePdf}
            className={`brutal-btn h-9 px-3 font-mono text-xs ${
              pdfPanelOpen ? 'brutal-btn-primary' : 'brutal-btn-dark'
            }`}
          >
            <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>PDF AUDIT</span>
          </button>
          <button
            type="button"
            onClick={onDownloadCsv}
            className="brutal-btn brutal-btn-secondary h-9 px-3 font-mono text-xs"
          >
            <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>CSV</span>
          </button>
          <button
            type="button"
            onClick={onCopySummary}
            className="brutal-btn brutal-btn-secondary h-9 px-3 font-mono text-xs"
          >
            {copiedMarkdown ? (
              <>
                <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>COPIED</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>COPY SUMMARY</span>
              </>
            )}
          </button>
        </div>
      </div>
    </div>
  );
});

/**
 * Memoized Table Row: prevents re-rendering unaffected website rows during
 * streaming, filtering, sorting, or modal interaction.
 */
const ResultRow = memo(function ResultRow({
  row,
  focus,
  onSelect,
}: {
  row: DomainDiagnosticResult;
  focus: DiagnosticFocus;
  onSelect: (row: DomainDiagnosticResult) => void;
}) {
  const plan = useMemo(() => buildDomainActionPlan(row), [row]);

  const issueSubtext = useMemo(() => {
    if (plan.criticalCount > 0 && plan.warningCount > 0) {
      return `${plan.criticalCount} critical, ${plan.warningCount} warning${plan.warningCount > 1 ? 's' : ''}`;
    }
    if (plan.criticalCount > 0) {
      return `${plan.criticalCount} critical issue${plan.criticalCount > 1 ? 's' : ''}`;
    }
    if (plan.warningCount > 0) {
      return `${plan.warningCount} warning${plan.warningCount > 1 ? 's' : ''}`;
    }
    if (row.overallStatus === 'PASS') {
      return 'All checks passed';
    }
    return 'Check details';
  }, [plan.criticalCount, plan.warningCount, row.overallStatus]);

  return (
    <tr
      onClick={() => onSelect(row)}
      className="cursor-pointer bg-white align-middle transition-colors duration-100 hover:bg-[#B7F52A]/15"
    >
      <td className="px-4 py-3">
        <div className="font-mono text-xs font-bold text-[#111111]">{row.domain}</div>
        <div
          className={`mt-0.5 text-[11px] font-medium ${
            plan.criticalCount > 0
              ? 'text-[#D62828]'
              : plan.warningCount > 0
                ? 'text-[#8C6200]'
                : 'text-[#52524E]'
          }`}
        >
          {issueSubtext}
        </div>
      </td>

      <td className="px-3 py-3">
        <div className="flex items-center gap-2">
          <StatusPill status={row.overallStatus} fixedWidth />
          <span className="font-mono text-xs font-bold tabular-nums text-[#111111]">
            {row.score}
          </span>
        </div>
      </td>

      {focus === 'overview' && (
        <>
          <td className="px-3 py-3">
            <StatusPill status={row.dns.status} />
            <div className="mt-1 max-w-[140px] truncate font-mono text-[11px] text-[#52524E]">
              {row.dns.mailProvider ?? row.dns.a[0] ?? 'No server IP'}
            </div>
          </td>
          <td className="px-3 py-3">
            <StatusPill status={row.emailAuth.status} />
            <div className="mt-1 font-mono text-[11px] text-[#52524E]">
              SPF {row.emailAuth.spf.lookupCount}/10 | p={row.emailAuth.dmarc.policy}
            </div>
          </td>
          <td className="px-3 py-3">
            <StatusPill status={row.ssl.status} />
            <div className="mt-1 font-mono text-[11px] text-[#52524E]">
              {row.ssl.daysRemaining !== null
                ? `${row.ssl.daysRemaining}d left`
                : (row.ssl.errorCode ?? 'Unavailable')}
            </div>
          </td>
          <td className="px-3 py-3">
            <StatusPill status={row.security.status} />
            <div className="mt-1 font-mono text-[11px] text-[#52524E]">
              {row.security.threatIntel.listed
                ? 'Flagged'
                : `${row.security.dnssec.hasDsRecord ? 'DNSSEC' : 'No DNSSEC'} | ${row.security.hsts.present ? 'HSTS' : 'No HSTS'}`}
            </div>
          </td>
          <td className="px-3 py-3">
            <StatusPill status={row.rdap.status} />
            <div className="mt-1 font-mono text-[11px] text-[#52524E]">
              {formatDaysHuman(row.rdap.daysUntilExpiry)}
            </div>
          </td>
          <td className="px-3 py-3">
            <StatusPill status={row.redirect.status} />
            <div className="mt-1 font-mono text-[11px] text-[#52524E]">
              {formatHopsHuman(
                row.redirect.hopCount,
                row.redirect.upgradesToHttps,
                row.redirect.loopDetected
              )}
            </div>
          </td>
        </>
      )}

      {focus === 'dns' && (
        <>
          <td className="px-3 py-3 font-mono text-xs">
            <div>{row.dns.a[0] ?? 'None'}</div>
            {row.dns.a.length > 1 && (
              <div className="text-[10px] text-[#52524E]">+{row.dns.a.length - 1} more</div>
            )}
          </td>
          <td className="px-3 py-3 font-mono text-xs">
            <div className="font-semibold">
              {row.dns.mailProvider ?? (row.dns.mx.length > 0 ? 'Custom Mail' : 'No Mail Setup')}
            </div>
            <div className="max-w-[200px] truncate text-[10px] text-[#52524E]">
              {row.dns.mx[0]?.exchange ?? 'None'}
            </div>
          </td>
          <td className="px-3 py-3 font-mono text-xs">
            <div className="max-w-[180px] truncate">{row.dns.ns[0] ?? 'None'}</div>
            <div className="text-[10px] text-[#52524E]">{row.dns.ns.length} active</div>
          </td>
          <td className="px-3 py-3">
            <StatusPill status={row.dns.ptr[0]?.status ?? 'UNAVAILABLE'} />
          </td>
        </>
      )}

      {focus === 'ssl' && (
        <>
          <td className="px-3 py-3">
            <StatusPill status={row.ssl.status} />
          </td>
          <td className="px-3 py-3 font-mono text-xs font-semibold tabular-nums">
            {row.ssl.daysRemaining !== null ? `${row.ssl.daysRemaining}d` : 'N/A'}
          </td>
          <td className="px-3 py-3 font-mono text-xs">
            <div>{row.ssl.protocol ?? 'N/A'}</div>
            <div className="max-w-[210px] truncate text-[10px] text-[#52524E]">
              {row.ssl.cipherName ?? 'N/A'}
            </div>
          </td>
          <td className="px-3 py-3 font-mono text-xs">
            {row.ssl.errorCode ? (
              <span className="font-semibold text-[#D62828]">{row.ssl.errorCode}</span>
            ) : (
              <span>
                {row.ssl.chainValid ? 'Verified' : 'Broken'} ({row.ssl.chainLength})
              </span>
            )}
          </td>
        </>
      )}

      {focus === 'email' && (
        <>
          <td className="px-3 py-3">
            <StatusPill
              status={row.emailAuth.spf.status}
              label={`${row.emailAuth.spf.lookupCount}/10`}
            />
          </td>
          <td className="px-3 py-3 font-mono text-xs">
            {row.emailAuth.spf.loopDetected ? 'LOOP DETECTED' : row.emailAuth.spf.allQualifier}
          </td>
          <td className="px-3 py-3">
            <StatusPill status={row.emailAuth.dmarc.status} label={`p=${row.emailAuth.dmarc.policy}`} />
          </td>
          <td className="px-3 py-3 font-mono text-[11px] text-[#52524E]">Requires selector</td>
        </>
      )}

      {focus === 'rdns' && (
        <>
          <td className="px-3 py-3 font-mono text-xs">
            {row.dns.ptr.length > 0 ? row.dns.ptr.map((p) => p.ip).join(', ') : 'No IPv4 found'}
          </td>
          <td className="max-w-[260px] truncate px-3 py-3 font-mono text-xs">
            {row.dns.ptr.flatMap((p) => p.hostnames).join(', ') || 'No PTR record'}
          </td>
          <td className="px-3 py-3">
            <StatusPill status={row.dns.ptr[0]?.status ?? 'UNAVAILABLE'} />
          </td>
        </>
      )}

      {focus === 'redirect' && (
        <>
          <td className="px-3 py-3">
            <StatusPill status={row.redirect.status} />
          </td>
          <td className="px-3 py-3 font-mono text-xs tabular-nums">
            {row.redirect.loopDetected ? 'LOOP' : `${row.redirect.hopCount} step(s)`}
          </td>
          <td className="px-3 py-3 font-mono text-xs">
            {row.redirect.upgradesToHttps ? 'YES (HTTPS)' : 'NO (HTTP)'}
          </td>
          <td className="max-w-[240px] truncate px-3 py-3 font-mono text-[11px]">
            {row.redirect.finalUrl ?? row.redirect.error ?? 'Unavailable'}
          </td>
        </>
      )}

      <td className="px-4 py-3 text-right">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onSelect(row);
          }}
          className="inline-flex h-8 cursor-pointer items-center justify-center gap-1.5 border-2 border-[#111111] bg-[#F7F6F2] px-2.5 font-mono text-[11px] font-bold leading-none text-[#111111] transition-colors hover:bg-[#B7F52A]"
        >
          <span>{plan.criticalCount > 0 || plan.warningCount > 0 ? 'VIEW FIXES' : 'VIEW REPORT'}</span>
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
  placeholder = 'yourdomain.com\nshop.yourdomain.com\nmail.yourdomain.com',
  sampleDomains = DEFAULT_SAMPLES,
  ctaLabel = 'RUN HEALTH CHECK',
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

  const [input, setInput] = useState('');
  const [focus, setFocus] = useState<DiagnosticFocus>(defaultFocus);
  const [statusFilter, setStatusFilter] = useState<'ALL' | CheckStatus>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortBy, setSortBy] = useState<SortMode>('urgent');
  const [scanning, setScanning] = useState(false);
  const [coldStartNotice, setColdStartNotice] = useState(false);
  const [totalExpected, setTotalExpected] = useState(0);
  const [results, setResults] = useState<DomainDiagnosticResult[]>([]);
  const [invalidEntries, setInvalidEntries] = useState<Array<{ input: string; reason: string }>>(
    []
  );
  const [truncatedCount, setTruncatedCount] = useState(0);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [scanDurationMs, setScanDurationMs] = useState<number | null>(null);
  const [copiedMarkdown, setCopiedMarkdown] = useState(false);
  const [pdfPanelOpen, setPdfPanelOpen] = useState(false);
  const [agencyName, setAgencyName] = useState('');
  const [agencyContact, setAgencyContact] = useState('');
  const [selectedDomain, setSelectedDomain] = useState<string | null>(null);
  const [modalInitialTab, setModalInitialTab] = useState<DrawerTab | null>(null);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const coldStartTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const turnstileContainerRef = useRef<HTMLDivElement | null>(null);
  const turnstileWidgetIdRef = useRef<string | null>(null);
  const hydratedRef = useRef(false);

  // Sync default focus when navigating to a specialized tool page
  useEffect(() => {
    setFocus(defaultFocus);
  }, [defaultFocus]);

  // Turnstile setup (when configured)
  useEffect(() => {
    if (!resolvedSiteKey || !turnstileContainerRef.current) return;

    let cancelled = false;
    const renderWidget = () => {
      if (cancelled || !window.turnstile || !turnstileContainerRef.current) return;
      if (turnstileWidgetIdRef.current) return;
      turnstileWidgetIdRef.current = window.turnstile.render(turnstileContainerRef.current, {
        sitekey: resolvedSiteKey,
        action: 'scan',
        theme: 'light',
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
  }, [resolvedSiteKey]);

  // Hydrate URL ?domains= OR restore preserved results from sessionStorage across tool navigation
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    const preset = params.get('domains') ?? params.get('domain');
    if (preset && preset.trim()) {
      const normalized = preset
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
        .join('\n');
      if (normalized) {
        setInput(normalized);
        hydratedRef.current = true;
        return;
      }
    }

    const saved = readPersistedState();
    if (saved) {
      setInput(saved.input);
      setResults(saved.results);
      setScanDurationMs(saved.scanDurationMs);
      setTotalExpected(saved.totalExpected);
    }
    hydratedRef.current = true;
  }, []);

  // Save scan results so switching top navigation tools preserves your work
  useEffect(() => {
    if (!hydratedRef.current || scanning) return;
    writePersistedState({
      input,
      results,
      scanDurationMs,
      totalExpected,
    });
  }, [input, results, scanDurationMs, totalExpected, scanning]);

  // Cleanup active requests on unmount
  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (coldStartTimerRef.current) clearTimeout(coldStartTimerRef.current);
    };
  }, []);

  const inputCount = useMemo(() => countInputDomains(input), [input]);

  const summary = useMemo(() => {
    let pass = 0;
    let warn = 0;
    let fail = 0;
    let unavailable = 0;
    for (const r of results) {
      if (r.overallStatus === 'PASS') pass++;
      else if (r.overallStatus === 'WARN') warn++;
      else if (r.overallStatus === 'FAIL') fail++;
      else unavailable++;
    }
    return { pass, warn, fail, unavailable };
  }, [results]);

  const displayedResults = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    const filtered = results.filter((r) => {
      if (statusFilter !== 'ALL' && r.overallStatus !== statusFilter) return false;
      if (query && !r.domain.toLowerCase().includes(query)) return false;
      return true;
    });

    if (sortBy === 'order' || scanning) {
      return filtered;
    }

    const copy = [...filtered];
    if (sortBy === 'urgent') {
      copy.sort((a, b) => {
        const diff = statusUrgencyRank(a.overallStatus) - statusUrgencyRank(b.overallStatus);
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
  }, [results, statusFilter, searchQuery, sortBy, scanning]);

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
    } else if (event.type === 'result') {
      setResults((prev) => [...prev, event.data]);
    } else if (event.type === 'error') {
      setErrorBanner(`Could not check ${event.domain}: ${event.message}`);
    } else if (event.type === 'done') {
      setScanDurationMs(event.durationMs);
    }
  }, []);

  async function startScan(overrideInput?: string) {
    const payloadText = (overrideInput ?? input).trim();
    if (!payloadText) {
      setErrorBanner('Enter at least one website address (for example: yoursite.com).');
      return;
    }

    if (resolvedSiteKey && !turnstileToken) {
      setErrorBanner('Please complete the quick security check before starting your scan.');
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setScanning(true);
    setColdStartNotice(false);
    setErrorBanner(null);
    setInvalidEntries([]);
    setTruncatedCount(0);
    setResults([]);
    setSelectedDomain(null);
    setTotalExpected(0);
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
          domains: payloadText,
          ...(turnstileToken ? { turnstileToken } : {}),
        }),
        signal: controller.signal,
      });

      if (coldStartTimerRef.current) {
        clearTimeout(coldStartTimerRef.current);
        coldStartTimerRef.current = null;
      }
      setColdStartNotice(false);

      if (!response.ok) {
        let errMessage = 'Could not complete your scan right now. Please try again in a moment.';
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

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let newlineIdx = buffer.indexOf('\n');
        while (newlineIdx !== -1) {
          const line = buffer.slice(0, newlineIdx).trim();
          buffer = buffer.slice(newlineIdx + 1);
          if (line) {
            handleStreamEvent(JSON.parse(line) as StreamEvent);
          }
          newlineIdx = buffer.indexOf('\n');
        }
      }

      const tail = buffer.trim();
      if (tail) {
        handleStreamEvent(JSON.parse(tail) as StreamEvent);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        setErrorBanner('Scan stopped.');
      } else {
        setErrorBanner('Could not reach the scanner right now. Please try again in a moment.');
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
  }

  function handleKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      if (!scanning) {
        void startScan();
      }
    }
  }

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

  function loadSampleBatch() {
    const text = sampleDomains.join('\n');
    setInput(text);
    void startScan(text);
  }

  function handleClear() {
    setInput('');
    setResults([]);
    setSelectedDomain(null);
    setInvalidEntries([]);
    setTruncatedCount(0);
    setErrorBanner(null);
    setScanDurationMs(null);
    setSearchQuery('');
    setStatusFilter('ALL');
    writePersistedState(null);
  }

  const progressPct =
    totalExpected > 0 ? Math.min(100, Math.round((results.length / totalExpected) * 100)) : 0;

  return (
    <div className="space-y-5">
      {/* Scanner Input Card */}
      <div className="brutal-card p-4 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Globe className="h-4 w-4 shrink-0 text-[#111111]" aria-hidden="true" />
            <label
              htmlFor="bulk-domain-input"
              className="font-mono text-xs font-bold uppercase tracking-wider text-[#111111]"
            >
              DOMAINS TO CHECK
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex h-7 items-center border-2 border-[#111111] px-2.5 font-mono text-xs font-semibold leading-none tabular-nums ${
                inputCount > MAX_FREE_DOMAINS ? 'bg-[#FFD026]' : 'bg-[#F7F6F2]'
              }`}
            >
              {inputCount} / {MAX_FREE_DOMAINS} DOMAINS
            </span>
            <button
              type="button"
              onClick={loadSampleBatch}
              disabled={scanning}
              className="inline-flex h-7 cursor-pointer items-center border-2 border-[#111111] bg-white px-2.5 font-mono text-xs font-semibold leading-none transition-colors hover:bg-[#B7F52A] disabled:opacity-50"
            >
              TRY EXAMPLE ({sampleDomains.length})
            </button>
          </div>
        </div>

        <textarea
          id="bulk-domain-input"
          rows={4}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder={placeholder}
          spellCheck={false}
          className="mt-3 w-full resize-y border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-sm leading-relaxed text-[#111111] placeholder:text-[#52524E]/80 focus:bg-white focus:outline-none"
        />

        {resolvedSiteKey && (
          <div className="mt-3">
            <div ref={turnstileContainerRef} />
          </div>
        )}

        <div className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => void startScan()}
              disabled={scanning}
              className="brutal-btn brutal-btn-primary h-11 px-5 text-sm uppercase tracking-wide"
            >
              {scanning ? (
                <>
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
                  <span>
                    {totalExpected > 1 && results.length > 0
                      ? `CHECKING ${results.length} OF ${totalExpected}`
                      : 'CHECKING...'}
                  </span>
                </>
              ) : (
                <>
                  <Play className="h-4 w-4 shrink-0 fill-current" aria-hidden="true" />
                  <span>{ctaLabel}</span>
                </>
              )}
            </button>

            {scanning && (
              <button
                type="button"
                onClick={() => abortRef.current?.abort()}
                className="brutal-btn brutal-btn-secondary h-11 px-4 text-xs uppercase"
              >
                <Square className="h-3.5 w-3.5 shrink-0 fill-current" aria-hidden="true" />
                <span>STOP</span>
              </button>
            )}

            {!scanning && (input.length > 0 || results.length > 0) && (
              <button
                type="button"
                onClick={handleClear}
                className="brutal-btn brutal-btn-secondary h-11 px-4 text-xs uppercase"
              >
                <RotateCcw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>CLEAR</span>
              </button>
            )}
          </div>

          <div className="font-mono text-[11px] text-[#52524E]">
            Up to {MAX_FREE_DOMAINS} domains per scan (one per line or comma-separated). Need 25 to
            150+ monitored domains or unbranded PDF reports?{' '}
            <a
              href="/domain-monitoring"
              className="font-bold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A]"
            >
              View plans
            </a>
            .
          </div>
        </div>

        {/* Startup Notice */}
        {coldStartNotice && (
          <div
            role="status"
            className="mt-4 flex items-center gap-3 border-2 border-[#111111] bg-[#FFD026] p-3 font-mono text-xs font-bold text-[#111111] shadow-[2px_2px_0px_#111111]"
          >
            <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
            <span>Starting up the scanner. Your first check may take 30 to 50 seconds.</span>
          </div>
        )}

        {/* Progress Bar */}
        {scanning && totalExpected > 0 && (
          <div className="mt-4">
            <div className="flex justify-between font-mono text-[11px] font-semibold">
              <span>CHECKING YOUR WEBSITES</span>
              <span className="tabular-nums">
                {results.length} of {totalExpected} ({progressPct}%)
              </span>
            </div>
            <div className="mt-1.5 h-3 w-full border-2 border-[#111111] bg-[#F7F6F2]">
              <div
                className="h-full bg-[#B7F52A] transition-all duration-150"
                style={{ width: `${progressPct}%` }}
              />
            </div>
          </div>
        )}

        {/* Error / Truncation / Invalid Notices */}
        {errorBanner && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 border-2 border-[#111111] bg-[#FF4D4D] p-3 font-mono text-xs font-semibold text-white"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{errorBanner}</span>
          </div>
        )}

        {(truncatedCount > 0 || invalidEntries.length > 0) && (
          <div className="mt-3 border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs text-[#111111]">
            {truncatedCount > 0 && (
              <div>
                Free tier scanned the first {MAX_FREE_DOMAINS} domains and skipped{' '}
                <strong>{truncatedCount}</strong> extra domain(s).{' '}
                <a
                  href="/domain-monitoring"
                  className="font-bold underline decoration-2 underline-offset-4 hover:bg-[#B7F52A]"
                >
                  Join Starter ($9/mo) or Agency ($29/mo) for 25 to 150+ domains &rarr;
                </a>
              </div>
            )}
            {invalidEntries.length > 0 && (
              <div className="mt-1">
                Skipped {invalidEntries.length} invalid address(es):{' '}
                {invalidEntries
                  .slice(0, 5)
                  .map((e) => `${e.input} (${e.reason})`)
                  .join(' | ')}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Single-Site Unified Report (Clean, Zero Duplicate Table/Filters) */}
      {results.length === 1 && !scanning && (
        <div className="space-y-4">
          <SingleSiteReport
            result={results[0]!}
            copiedMarkdown={copiedMarkdown}
            pdfPanelOpen={pdfPanelOpen}
            onTogglePdf={() => setPdfPanelOpen((prev) => !prev)}
            onDownloadCsv={() => downloadCsvReport(results)}
            onCopySummary={handleCopyMarkdown}
            onOpenReport={handleSelectRow}
          />

          {pdfPanelOpen && (
            <div className="brutal-card bg-[#B7F52A]/15 p-4 sm:p-5">
              <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
                <div className="grid flex-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="pdf-agency-name-single"
                      className="block font-mono text-[11px] font-bold uppercase text-[#111111]"
                    >
                      Prepared By (Optional Agency / Name)
                    </label>
                    <input
                      id="pdf-agency-name-single"
                      type="text"
                      value={agencyName}
                      onChange={(e) => setAgencyName(e.target.value)}
                      placeholder="Acme Digital"
                      className="mt-1 h-9 w-full border-2 border-[#111111] bg-white px-2.5 font-mono text-xs text-[#111111] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="pdf-agency-contact-single"
                      className="block font-mono text-[11px] font-bold uppercase text-[#111111]"
                    >
                      Contact Info (Optional Email / Website)
                    </label>
                    <input
                      id="pdf-agency-contact-single"
                      type="text"
                      value={agencyContact}
                      onChange={(e) => setAgencyContact(e.target.value)}
                      placeholder="hello@acmedigital.com"
                      className="mt-1 h-9 w-full border-2 border-[#111111] bg-white px-2.5 font-mono text-xs text-[#111111] focus:outline-none"
                    />
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => printAuditPdfReport(results, { agencyName, agencyContact })}
                    className="brutal-btn brutal-btn-primary h-9 px-4 font-mono text-xs uppercase"
                  >
                    <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>PRINT / SAVE PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setPdfPanelOpen(false)}
                    className="brutal-btn brutal-btn-secondary h-9 px-3 font-mono text-xs"
                  >
                    CLOSE
                  </button>
                </div>
              </div>
              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-[#2A2A28]">
                <span>Free PDF includes a subtle &quot;Audited by domainschecker.net&quot; footer.</span>
                <a
                  href="/domain-monitoring"
                  className="font-bold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A]"
                >
                  Unbranded PDFs + Custom Logo on Agency ($29/mo) &rarr;
                </a>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Multi-Site Batch Health KPI Filter Bar (Only Shown for 2+ Domains — Single Source of Filtering) */}
      {results.length > 1 && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <button
            type="button"
            onClick={() => setStatusFilter('ALL')}
            className={`cursor-pointer border-2 border-[#111111] p-3.5 text-left transition-colors ${
              statusFilter === 'ALL'
                ? 'bg-[#111111] text-white shadow-[3px_3px_0px_#B7F52A]'
                : 'bg-white text-[#111111] hover:bg-[#F7F6F2]'
            }`}
          >
            <div className="font-mono text-[10px] font-semibold uppercase tracking-wider opacity-75">
              All Checked
            </div>
            <div className="mt-1 font-display text-2xl font-bold tabular-nums">{results.length}</div>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter('FAIL')}
            className={`cursor-pointer border-2 border-[#111111] p-3.5 text-left transition-colors ${
              statusFilter === 'FAIL'
                ? 'bg-[#FF4D4D] text-white shadow-[3px_3px_0px_#111111]'
                : 'bg-white text-[#111111] hover:bg-[#FF4D4D]/10'
            }`}
          >
            <div className="font-mono text-[10px] font-semibold uppercase tracking-wider opacity-80">
              Critical
            </div>
            <div className="mt-1 font-display text-2xl font-bold tabular-nums">{summary.fail}</div>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter('WARN')}
            className={`cursor-pointer border-2 border-[#111111] p-3.5 text-left transition-colors ${
              statusFilter === 'WARN'
                ? 'bg-[#FFD026] text-[#111111] shadow-[3px_3px_0px_#111111]'
                : 'bg-white text-[#111111] hover:bg-[#FFD026]/20'
            }`}
          >
            <div className="font-mono text-[10px] font-semibold uppercase tracking-wider opacity-80">
              Warnings
            </div>
            <div className="mt-1 font-display text-2xl font-bold tabular-nums">{summary.warn}</div>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter('PASS')}
            className={`cursor-pointer border-2 border-[#111111] p-3.5 text-left transition-colors ${
              statusFilter === 'PASS'
                ? 'bg-[#B7F52A] text-[#111111] shadow-[3px_3px_0px_#111111]'
                : 'bg-white text-[#111111] hover:bg-[#B7F52A]/25'
            }`}
          >
            <div className="font-mono text-[10px] font-semibold uppercase tracking-wider opacity-80">
              Healthy
            </div>
            <div className="mt-1 font-display text-2xl font-bold tabular-nums">{summary.pass}</div>
          </button>
        </div>
      )}

      {/* Multi-Site Results Table (Shown When Scanning or When 2+ Domains Checked) */}
      {(results.length > 1 || (results.length === 1 && scanning)) && (
        <div className="brutal-card overflow-hidden">
          {/* Top Toolbar: View Tabs & Export Buttons */}
          <div className="flex flex-col gap-3 border-b-2 border-[#111111] bg-[#F7F6F2] p-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Result view">
              {FOCUS_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={focus === tab.id}
                  onClick={() => setFocus(tab.id)}
                  className={`inline-flex h-9 cursor-pointer items-center justify-center border-2 border-[#111111] px-3 font-mono text-xs font-semibold leading-none transition-colors ${
                    focus === tab.id
                      ? 'bg-[#111111] text-[#B7F52A]'
                      : 'bg-white text-[#111111] hover:bg-[#B7F52A]/40'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setPdfPanelOpen((prev) => !prev)}
                className="brutal-btn brutal-btn-dark h-9 px-3 font-mono text-xs"
              >
                <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>PDF AUDIT</span>
              </button>
              <button
                type="button"
                onClick={() => downloadCsvReport(results)}
                className="brutal-btn brutal-btn-secondary h-9 px-3 font-mono text-xs"
              >
                <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>CSV</span>
              </button>
              <button
                type="button"
                onClick={handleCopyMarkdown}
                className="brutal-btn brutal-btn-primary h-9 px-3 font-mono text-xs"
              >
                {copiedMarkdown ? (
                  <>
                    <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>COPIED</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>COPY SUMMARY</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Client-Side Printable PDF Audit Panel */}
          {pdfPanelOpen && (
            <div className="border-b-2 border-[#111111] bg-[#B7F52A]/15 px-4 py-4">
              <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
                <div className="grid flex-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="pdf-agency-name"
                      className="block font-mono text-[11px] font-bold uppercase text-[#111111]"
                    >
                      Prepared By (Optional Agency / Name)
                    </label>
                    <input
                      id="pdf-agency-name"
                      type="text"
                      value={agencyName}
                      onChange={(e) => setAgencyName(e.target.value)}
                      placeholder="Acme Digital"
                      className="mt-1 h-9 w-full border-2 border-[#111111] bg-white px-2.5 font-mono text-xs text-[#111111] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="pdf-agency-contact"
                      className="block font-mono text-[11px] font-bold uppercase text-[#111111]"
                    >
                      Contact Info (Optional Email / Website)
                    </label>
                    <input
                      id="pdf-agency-contact"
                      type="text"
                      value={agencyContact}
                      onChange={(e) => setAgencyContact(e.target.value)}
                      placeholder="hello@acmedigital.com"
                      className="mt-1 h-9 w-full border-2 border-[#111111] bg-white px-2.5 font-mono text-xs text-[#111111] focus:outline-none"
                    />
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      printAuditPdfReport(results, { agencyName, agencyContact })
                    }
                    className="brutal-btn brutal-btn-primary h-9 px-4 font-mono text-xs uppercase"
                  >
                    <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>PRINT / SAVE PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setPdfPanelOpen(false)}
                    className="brutal-btn brutal-btn-secondary h-9 px-3 font-mono text-xs"
                  >
                    CLOSE
                  </button>
                </div>
              </div>
              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-[#2A2A28]">
                <span>
                  Sorted Most Urgent First. Free PDF includes a subtle &quot;Audited by
                  domainschecker.net&quot; footer.
                </span>
                <a
                  href="/domain-monitoring"
                  className="font-bold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A]"
                >
                  Remove branding + Custom Logo + Client Folders on Agency ($29/mo) &rarr;
                </a>
              </div>
            </div>
          )}

          {/* Clean Search & Sort Bar (No Duplicate Status Filter Buttons) */}
          {results.length > 1 && (
            <div className="flex flex-col gap-2.5 border-b-2 border-[#111111] bg-white px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="font-mono text-xs text-[#52524E]">
                Showing <strong className="text-[#111111]">{displayedResults.length}</strong> of{' '}
                <strong className="text-[#111111]">{results.length}</strong> domains
                {scanDurationMs !== null ? ` (${(scanDurationMs / 1000).toFixed(1)}s)` : ''}
              </div>

              <div className="flex flex-wrap items-center gap-2">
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
                    placeholder="Filter domains..."
                    className="h-8 w-full border-2 border-[#111111] bg-[#F7F6F2] pl-8 pr-2.5 font-mono text-xs text-[#111111] placeholder:text-[#52524E] focus:bg-white focus:outline-none"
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
                    className="h-8 border-2 border-[#111111] bg-[#F7F6F2] px-2 font-mono text-xs font-semibold text-[#111111] focus:bg-white focus:outline-none"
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
          )}

          {/* Responsive Table */}
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b-2 border-[#111111] bg-[#111111] font-mono text-[11px] uppercase tracking-wider text-[#F7F6F2]">
                  <th className="px-4 py-3">Website</th>
                  <th className="px-3 py-3">Status &amp; Score</th>
                  {focus === 'overview' && (
                    <>
                      <th className="px-3 py-3">DNS &amp; Mail</th>
                      <th className="px-3 py-3">Email Safety</th>
                      <th className="px-3 py-3">SSL Padlock</th>
                      <th className="px-3 py-3">Safety</th>
                      <th className="px-3 py-3">Renewal</th>
                      <th className="px-3 py-3">Redirects</th>
                    </>
                  )}
                  {focus === 'dns' && (
                    <>
                      <th className="px-3 py-3">Server IP (A)</th>
                      <th className="px-3 py-3">Email Provider / MX</th>
                      <th className="px-3 py-3">Nameservers</th>
                      <th className="px-3 py-3">Reverse DNS</th>
                    </>
                  )}
                  {focus === 'ssl' && (
                    <>
                      <th className="px-3 py-3">Status</th>
                      <th className="px-3 py-3">Days Left</th>
                      <th className="px-3 py-3">Encryption / Cipher</th>
                      <th className="px-3 py-3">Trust Chain / Issue</th>
                    </>
                  )}
                  {focus === 'email' && (
                    <>
                      <th className="px-3 py-3">SPF Lookups</th>
                      <th className="px-3 py-3">SPF Rule</th>
                      <th className="px-3 py-3">DMARC Policy</th>
                      <th className="px-3 py-3">DKIM</th>
                    </>
                  )}
                  {focus === 'rdns' && (
                    <>
                      <th className="px-3 py-3">Server IP(s)</th>
                      <th className="px-3 py-3">PTR Hostname(s)</th>
                      <th className="px-3 py-3">Status</th>
                    </>
                  )}
                  {focus === 'redirect' && (
                    <>
                      <th className="px-3 py-3">Status</th>
                      <th className="px-3 py-3">Steps</th>
                      <th className="px-3 py-3">Uses HTTPS</th>
                      <th className="px-3 py-3">Final Page</th>
                    </>
                  )}
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y-2 divide-[#111111]/15">
                {displayedResults.length > 0 ? (
                  displayedResults.map((row) => (
                    <ResultRow
                      key={row.domain}
                      row={row}
                      focus={focus}
                      onSelect={handleSelectRow}
                    />
                  ))
                ) : (
                  <tr>
                    <td
                      colSpan={9}
                      className="bg-white px-4 py-8 text-center font-mono text-xs text-[#52524E]"
                    >
                      No websites match your current filter.{' '}
                      <button
                        type="button"
                        onClick={() => {
                          setStatusFilter('ALL');
                          setSearchQuery('');
                        }}
                        className="cursor-pointer font-bold text-[#111111] underline"
                      >
                        Show all websites
                      </button>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Automated Monitoring Waitlist Bar */}
      <WaitlistBar webhookUrl={resolvedWebhook} source={`scanner-${defaultFocus}`} compact />

      {/* Full-Screen / Centered Inspection Modal Overlay */}
      <ResultDrawer
        result={selectedResult}
        allResults={displayedResults}
        initialTab={modalInitialTab ?? focusToDrawerTab(focus)}
        openTechnical={modalInitialTab !== null}
        onSelectResult={handleSelectRow}
        onClose={handleCloseModal}
      />
    </div>
  );
}
