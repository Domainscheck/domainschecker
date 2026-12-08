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
  AlertTriangle,
  ArrowDown,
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
  Sparkles,
  Square,
  X,
} from 'lucide-react';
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
import { buildMarkdownReport, downloadCsvReport } from './exporters';
import { CopyFixBriefButton, FixRecordBlock, ScopeNoticeCallout } from './FixRecordBlock';
import { FocusedSingleReport, getModuleStatusForFocus } from './FocusedSingleReport';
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

interface QuotaState {
  perScanLimit: number;
  hour: { remaining: number; limit: number; resetAt: number };
  day: { remaining: number; limit: number; resetAt: number };
}

const MAX_FREE_DOMAINS = MAX_PER_SCAN;
const DEFAULT_SAMPLES = ['cloudflare.com', 'github.com', 'example.com'];
const DEFAULT_PLACEHOLDER =
  'Paste domains, URLs, emails, or messy lists (e.g. 1. https://example.com/path) — include a TLD like .com/.io';
const EMPTY_EXTRACTION: ExtractionResult = {
  valid: [],
  overflow: [],
  totalValidFound: 0,
  duplicatesRemoved: 0,
  emailsExtracted: 0,
  ignoredLines: [],
  truncated: false,
};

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

function getSessionStorageKey(mode: DiagnosticFocus): string {
  return `dc_scan_state_v2_${mode}`;
}

const FOCUS_TABS: ReadonlyArray<{ id: DiagnosticFocus; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'dns', label: 'DNS & Mail' },
  { id: 'ssl', label: 'SSL / TLS' },
  { id: 'email', label: 'Email Auth' },
  { id: 'rdns', label: 'Reverse DNS' },
  { id: 'redirect', label: 'Redirects' },
];

const SCANNING_STEPS_BY_FOCUS: Record<DiagnosticFocus, readonly string[]> = {
  overview: ['DNS & MX', 'SPF / DMARC / BIMI', 'SSL / TLS Chain', 'Security & DNSBL', 'RDAP Expiry', 'HTTP Redirects'],
  dns: ['A / AAAA / CNAME', 'MX Host Readiness', 'NS Redundancy', 'SOA & TXT', 'CAA & DNSSEC', 'Dangling CNAME'],
  ssl: ['TCP Port 443 SNI', 'Cert Validity & Expiry', 'Trust Chain', 'SANs & Protocol', 'TLS 1.2 / 1.3 Probes', 'CAA & DNSSEC'],
  email: ['Recursive SPF DFS', 'DMARC Policy & rua=', 'DKIM Selector', 'BIMI Readiness', 'MTA-STS & TLS-RPT', 'MX-IP DNSBL'],
  rdns: ['IPv4 (A) Lookup', 'IPv6 (AAAA) Lookup', 'PTR Resolution', 'FCrDNS Confirmation'],
  redirect: ['HTTP Root GET', '301 / 302 / 308 Hops', 'Location Targets', 'Loop & Downgrade Check', 'Final Status'],
};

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

function readPersistedState(mode: DiagnosticFocus): PersistedScanState | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.sessionStorage.getItem(getSessionStorageKey(mode));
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

function writePersistedState(mode: DiagnosticFocus, state: PersistedScanState | null): void {
  if (typeof window === 'undefined') return;
  try {
    const key = getSessionStorageKey(mode);
    if (!state || (state.results.length === 0 && !state.input.trim())) {
      window.sessionStorage.removeItem(key);
      return;
    }
    window.sessionStorage.setItem(key, JSON.stringify(state));
  } catch {
    // ignore storage quota errors
  }
}

function formatDnsMeta(dns: DomainDiagnosticResult['dns']): string {
  if (dns.status === 'UNAVAILABLE') return 'DNS unreachable';
  if (dns.a.length === 0 && dns.aaaa.length === 0) return 'No A record';
  if (dns.mxReadiness && dns.mxReadiness.unresolvableHosts.length > 0) return 'Broken MX host';
  if (dns.mailProvider) return dns.mailProvider;
  if (dns.mx.length > 0) return 'Custom MX';
  return dns.a[0] ? `No MX (${dns.a[0]})` : 'No MX record';
}

function formatEmailMeta(email: DomainDiagnosticResult['emailAuth']): string {
  if (email.status === 'UNAVAILABLE') return 'Check failed';
  if (email.spf.loopDetected) return 'SPF loop';
  if (email.spf.lookupCount > email.spf.maxLookups) {
    return `SPF ${email.spf.lookupCount}/${email.spf.maxLookups} over limit`;
  }
  if (!email.spf.record && email.dmarc.policy === 'missing') return 'No SPF or DMARC';
  if (!email.spf.record) return 'SPF missing';
  if (email.dmarc.policy === 'missing') return 'DMARC missing';
  if (email.dmarc.policy === 'none') return 'DMARC p=none';
  if (email.spf.lookupCount >= 9) return `SPF ${email.spf.lookupCount}/10 near limit`;
  return `SPF ${email.spf.lookupCount}/10 · ${email.dmarc.policy}`;
}

function formatSslMeta(ssl: DomainDiagnosticResult['ssl']): string {
  if (ssl.connectionState && ssl.connectionState !== 'connected') {
    switch (ssl.connectionState) {
      case 'dns_failed':
        return 'DNS failed';
      case 'blocked_private_ip':
        return 'Private IP blocked';
      case 'connection_refused':
        return 'Port 443 refused';
      case 'timeout':
        return 'Handshake timeout';
      default:
        return 'Handshake unavailable';
    }
  }
  if (ssl.errorCode) {
    switch (ssl.errorCode) {
      case 'CERT_HAS_EXPIRED':
        return 'Expired';
      case 'ERR_TLS_CERT_ALTNAME_INVALID':
        return 'Host mismatch';
      case 'DEPTH_ZERO_SELF_SIGNED_CERT':
      case 'SELF_SIGNED_CERT_IN_CHAIN':
        return 'Self-signed';
      case 'ECONNREFUSED':
        return 'Port 443 refused';
      default:
        return ssl.errorCode;
    }
  }
  if (!ssl.valid || !ssl.chainValid) return 'Invalid chain';
  if (ssl.daysRemaining !== null) {
    if (ssl.daysRemaining <= 0) return 'Expired';
    if (ssl.daysRemaining <= 30) return `Expires in ${ssl.daysRemaining}d`;
    return `${ssl.daysRemaining}d left`;
  }
  return 'Unavailable';
}

function formatSecurityMeta(sec: DomainDiagnosticResult['security']): string {
  const mailRep = sec.mailReputation ?? sec.dnsbl;
  if (sec.threatIntel.listed) return 'Threat feed match';
  if (sec.dnssec.validationState === 'signed_invalid') return 'DNSSEC invalid';
  if (mailRep && mailRep.hits.length > 0) {
    const count = mailRep.hits.length;
    return count === 1 ? 'Mail IP listed' : `${count} mail IP hits`;
  }
  if (sec.status === 'UNAVAILABLE') return 'Check unavailable';
  return 'No feed matches';
}

function formatRdapMeta(rdap: DomainDiagnosticResult['rdap']): string {
  if (rdap.daysUntilExpiry === null) return 'WHOIS private';
  if (rdap.daysUntilExpiry <= 0) return 'Expired';
  if (rdap.daysUntilExpiry <= 30) return `Expires in ${rdap.daysUntilExpiry}d`;
  if (rdap.daysUntilExpiry >= 365) {
    const yrs = (rdap.daysUntilExpiry / 365.25).toFixed(1).replace(/\.0$/, '');
    return `${yrs} yrs left`;
  }
  return `${rdap.daysUntilExpiry}d left`;
}

function formatRedirectMeta(redirect: DomainDiagnosticResult['redirect']): string {
  if (redirect.loopDetected) return 'Redirect loop';
  if (redirect.maxHopsExceeded) return 'Too many hops';
  if (redirect.status === 'UNAVAILABLE') return 'Unreachable';
  if (redirect.finalStatusCode !== null && redirect.finalStatusCode >= 400) {
    return `HTTP ${redirect.finalStatusCode}`;
  }
  if (!redirect.upgradesToHttps) return 'No HTTPS redirect';
  if (redirect.hopCount === 0) return 'Direct HTTPS';
  const hopWord = redirect.hopCount === 1 ? 'hop' : 'hops';
  return `${redirect.hopCount} ${hopWord} to HTTPS`;
}

interface RowFinding {
  severity: 'FAIL' | 'WARN' | 'UNAVAILABLE';
  label: string;
  tab: DrawerTab;
}

function getRowFindings(row: DomainDiagnosticResult): RowFinding[] {
  const findings: RowFinding[] = [];

  if (row.emailAuth.status === 'FAIL' || row.emailAuth.status === 'WARN') {
    let label = 'Email auth needs review';
    if (row.emailAuth.spf.loopDetected) label = 'Email sender rule loop';
    else if (row.emailAuth.spf.lookupCount > row.emailAuth.spf.maxLookups) {
      label = `SPF over 10-service limit`;
    } else if (!row.emailAuth.spf.record && row.emailAuth.dmarc.policy === 'missing') {
      label = 'No email spam protection';
    } else if (!row.emailAuth.spf.record) {
      label = 'Missing email sender rule';
    } else if (row.emailAuth.dmarc.policy === 'missing') {
      label = 'Missing anti-spoofing rule';
    } else if (row.emailAuth.dmarc.policy === 'none') {
      label = 'Email protection monitor-only';
    } else if (row.emailAuth.spf.lookupCount >= 9) {
      label = `Email rule near 10-limit`;
    }
    findings.push({
      severity: row.emailAuth.status,
      label,
      tab: 'email',
    });
  }

  if (row.ssl.status === 'FAIL' || row.ssl.status === 'WARN') {
    const sslText = formatSslMeta(row.ssl);
    findings.push({
      severity: row.ssl.status,
      label: sslText.toLowerCase().startsWith('ssl')
        ? sslText
        : `HTTPS ${sslText.toLowerCase()}`,
      tab: 'ssl',
    });
  }

  if (row.security.status === 'FAIL' || row.security.status === 'WARN') {
    findings.push({
      severity: row.security.status,
      label: formatSecurityMeta(row.security),
      tab: 'security',
    });
  }

  if (row.redirect.status === 'FAIL' || row.redirect.status === 'WARN') {
    const redirectLabel =
      row.redirect.finalStatusCode === 403
        ? 'Firewall blocked check (403)'
        : formatRedirectMeta(row.redirect);
    findings.push({
      severity: row.redirect.status,
      label: redirectLabel,
      tab: 'redirect',
    });
  }

  if (row.dns.status === 'FAIL' || row.dns.status === 'WARN') {
    findings.push({
      severity: row.dns.status,
      label: formatDnsMeta(row.dns),
      tab: 'dns',
    });
  }

  if (row.rdap.status === 'FAIL' || row.rdap.status === 'WARN') {
    const rdapText = formatRdapMeta(row.rdap);
    findings.push({
      severity: row.rdap.status,
      label: `Domain ${rdapText.toLowerCase()}`,
      tab: 'rdap',
    });
  }

  // Sort FAIL before WARN so urgent blockers always surface first
  findings.sort((a, b) => statusUrgencyRank(a.severity) - statusUrgencyRank(b.severity));
  return findings;
}

const CheckMatrix = memo(function CheckMatrix({
  row,
  onSelect,
}: {
  row: DomainDiagnosticResult;
  onSelect: (row: DomainDiagnosticResult, tab?: DrawerTab) => void;
}) {
  const items: ReadonlyArray<{
    code: string;
    name: string;
    status: CheckStatus;
    detail: string;
    tab: DrawerTab;
  }> = [
    { code: 'DNS', name: 'DNS & Mail', status: row.dns.status, detail: formatDnsMeta(row.dns), tab: 'dns' },
    { code: 'MAIL', name: 'Email Auth', status: row.emailAuth.status, detail: formatEmailMeta(row.emailAuth), tab: 'email' },
    { code: 'SSL', name: 'SSL / TLS', status: row.ssl.status, detail: formatSslMeta(row.ssl), tab: 'ssl' },
    { code: 'SEC', name: 'Security', status: row.security.status, detail: formatSecurityMeta(row.security), tab: 'security' },
    { code: 'EXP', name: 'Expiry', status: row.rdap.status, detail: formatRdapMeta(row.rdap), tab: 'rdap' },
    { code: 'WEB', name: 'Redirects', status: row.redirect.status, detail: formatRedirectMeta(row.redirect), tab: 'redirect' },
  ];

  return (
    <div className="inline-flex items-center gap-1.5">
      {items.map((item) => (
        <button
          key={item.code}
          type="button"
          title={`${item.name}: ${item.detail}`}
          aria-label={`${item.name}: ${item.status} (${item.detail})`}
          onClick={(e) => {
            e.stopPropagation();
            onSelect(row, item.tab);
          }}
          className={`inline-flex h-7 w-[44px] cursor-pointer items-center justify-center border-[1.5px] border-[#111111] font-mono text-[10px] font-bold uppercase tracking-wider leading-none transition-transform duration-100 hover:-translate-y-0.5 status-${item.status}`}
        >
          {item.code}
        </button>
      ))}
    </div>
  );
});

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

  const hasCategoryFail =
    result.overallStatus === 'FAIL' ||
    (result.scoring
      ? Object.values(result.scoring.categories).some((c) => c.status === 'FAIL')
      : false);
  const hasCategoryWarn =
    result.overallStatus === 'WARN' ||
    (result.scoring
      ? Object.values(result.scoring.categories).some((c) => c.status === 'WARN')
      : false);

  const borderAccent =
    plan.criticalCount > 0 || hasCategoryFail
      ? 'border-l-[6px] border-l-[#FF4D4D]'
      : plan.warningCount > 0 || hasCategoryWarn
        ? 'border-l-[6px] border-l-[#FFD026]'
        : 'border-l-[6px] border-l-[#B7F52A]';

  const checkCards: ReadonlyArray<{
    label: string;
    status: CheckStatus;
    detail: string;
    tab: DrawerTab;
  }> = [
    {
      label: 'Website Connection',
      status: result.dns.status,
      detail: formatDnsMeta(result.dns),
      tab: 'dns',
    },
    {
      label: 'Email Delivery',
      status: result.emailAuth.status,
      detail:
        result.emailAuth.status === 'PASS'
          ? 'Protected (SPF & DMARC)'
          : formatEmailMeta(result.emailAuth),
      tab: 'email',
    },
    {
      label: 'HTTPS Lock',
      status: result.ssl.status,
      detail: formatSslMeta(result.ssl),
      tab: 'ssl',
    },
    {
      label: 'Safety & Blocklists',
      status: result.security.status,
      detail: formatSecurityMeta(result.security),
      tab: 'security',
    },
    {
      label: 'Domain Renewal',
      status: result.rdap.status,
      detail: formatRdapMeta(result.rdap),
      tab: 'rdap',
    },
    {
      label: 'Address Redirects',
      status: result.redirect.status,
      detail: formatRedirectMeta(result.redirect),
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
              <span className="font-mono text-sm font-bold tracking-tight text-[#111111]">
                {result.domain}
              </span>
              <span className="inline-flex h-6 items-center border-2 border-[#111111] bg-[#F7F6F2] px-2 font-mono text-xs font-bold leading-none tabular-nums dark:border-[#2C3240] dark:bg-[#191D27]">
                SCORE {result.scoring ? (result.scoring.overallScore ?? 'N/A') : result.score}
                {result.scoring?.overallScore === null ? '' : '/100'}
              </span>
              {result.scoring && (
                <span className="inline-flex h-6 items-center border border-[#111111]/30 bg-white px-2 font-mono text-[11px] font-semibold leading-none tabular-nums text-[#52524E] dark:border-[#2C3240] dark:bg-[#13161D] dark:text-[#94A3B8]">
                  COVERAGE {result.scoring.coverage.percentage}% ({result.scoring.coverage.tested}/
                  {result.scoring.coverage.total})
                </span>
              )}
              <span className="font-mono text-[11px] tabular-nums text-[#52524E]">
                {(result.durationMs / 1000).toFixed(2)}s
              </span>
            </div>

            <h2 className="mt-3.5 text-xl font-bold leading-snug tracking-tight text-[#111111] sm:text-2xl">
              {plan.headline}
            </h2>
            <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-[#2A2A28]">
              {plan.summary}
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <CopyFixBriefButton result={result} focus="overview" />
            <button
              type="button"
              onClick={() => onOpenReport(result)}
              className="brutal-btn brutal-btn-primary h-10 px-4 text-xs uppercase tracking-wide"
            >
              <span>{topProblems.length > 0 ? 'Full Fix Guide' : 'Full Report'}</span>
              <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Category Score Cards */}
        {result.scoring && (
          <div className="mt-5 border-t border-[#111111]/12 pt-5 dark:border-white/10">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E] dark:text-[#94A3B8]">
                Category Breakdown
              </span>
              <span className="font-mono text-[11px] tabular-nums text-[#52524E] dark:text-[#94A3B8]">
                {result.scoring.coverage.tested}/{result.scoring.coverage.total} checks evaluated
              </span>
            </div>
            <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              {Object.values(result.scoring.categories).map((cat) => (
                <div
                  key={cat.key}
                  className="flex flex-col justify-between border-2 border-[#111111] bg-[#F7F6F2] p-3.5 transition-colors duration-150 dark:border-[#2C3240] dark:bg-[#191D27] dark:hover:border-[#3C4457]"
                >
                  <div className="font-mono text-[11px] font-semibold leading-snug text-[#52524E] dark:text-[#94A3B8]">
                    {cat.label}
                  </div>
                  <div className="mt-3.5 flex items-end justify-between gap-2">
                    <div className="flex items-baseline gap-0.5 tabular-nums">
                      <span className="font-display text-2xl font-bold leading-none text-[#111111]">
                        {cat.score !== null ? cat.score : 'N/A'}
                      </span>
                      {cat.score !== null && (
                        <span className="font-mono text-[11px] font-medium text-[#52524E]">
                          /100
                        </span>
                      )}
                    </div>
                    <StatusPill status={cat.status} compact />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* 1. WHAT NEEDS YOUR ATTENTION (Plain-English Issues + Exact Next Step) */}
        {topProblems.length > 0 && (
          <div className="mt-5 space-y-2.5 border-t border-[#111111]/12 pt-5 dark:border-white/10">
            <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#111111]">
              What needs your attention ({plan.criticalCount + plan.warningCount})
            </div>
            <div className="space-y-2.5">
              {topProblems.map((item) => (
                <div
                  key={item.id}
                  className={`border-2 border-[#111111] bg-white p-3.5 sm:p-4 ${
                    item.severity === 'FAIL'
                      ? 'border-l-[5px] border-l-[#FF4D4D]'
                      : 'border-l-[5px] border-l-[#FFD026]'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusPill status={item.severity} label={item.actionNeeded} compact />
                      <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52524E]">
                        {item.category}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => onOpenReport(result, item.tab)}
                      className="inline-flex cursor-pointer items-center gap-1 font-mono text-[11px] font-bold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A]"
                    >
                      <span>Step-by-step fix</span>
                      <ArrowRight className="h-3 w-3 shrink-0" aria-hidden="true" />
                    </button>
                  </div>
                  <h3 className="mt-2 text-sm font-bold leading-snug text-[#111111] sm:text-base">
                    {item.title}
                  </h3>
                  <p className="mt-1 text-xs leading-relaxed text-[#2A2A28] sm:text-sm">
                    <strong className="font-semibold text-[#111111]">Why it matters:</strong>{' '}
                    {item.impact}
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#111111] sm:text-sm">
                    <strong className="font-semibold">What to do next:</strong> {item.fix}
                  </p>
                  {item.fixRecord && <FixRecordBlock fixRecord={item.fixRecord} />}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* 2. WHAT IS WORKING WELL (Reassuring Plain-English Checklist) */}
        {plan.passedItems.length > 0 && (
          <div className="mt-5 border-t border-[#111111]/12 pt-5 dark:border-white/10">
            <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E] dark:text-[#94A3B8]">
              What is working well ({plan.passedItems.length})
            </div>
            <ul className="mt-3 grid gap-2.5 sm:grid-cols-2">
              {plan.passedItems.map((item) => (
                <li
                  key={item.id}
                  className="flex items-start gap-2.5 border border-[#111111]/15 bg-[#F7F6F2] px-3.5 py-2.5 text-xs leading-snug text-[#111111] sm:text-sm dark:border-[#2C3240] dark:bg-[#191D27]"
                >
                  <CheckCircle2
                    className="mt-0.5 h-4 w-4 shrink-0 text-[#3F7A00]"
                    aria-hidden="true"
                  />
                  <span>{item.title}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* 3. OPTIONAL SECURITY ENHANCEMENTS (Calm, Non-Alarmist) */}
        {plan.optionalItems.length > 0 && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border border-[#111111]/20 bg-[#F7F6F2] px-3.5 py-2.5 text-xs text-[#2A2A28] dark:border-[#2C3240] dark:bg-[#191D27]">
            <span>
              <strong className="font-semibold text-[#111111]">
                Optional hardening (no urgent action required):
              </strong>{' '}
              {plan.optionalItems[0]!.title}.
            </span>
            <button
              type="button"
              onClick={() => onOpenReport(result)}
              className="cursor-pointer font-mono text-[11px] font-semibold text-[#111111] underline decoration-[#111111]/40 decoration-2 underline-offset-4 transition-colors hover:decoration-[#111111] dark:text-[#F3F5F8] dark:decoration-[#FF7A2F]/60 dark:hover:text-[#FF8E4D]"
            >
              View details
            </button>
          </div>
        )}

        {/* 6-Area Quick Health Strip (Click Any Card for Technical Records) */}
        <div className="mt-5 border-t border-[#111111]/12 pt-5 dark:border-white/10">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {checkCards.map((card) => (
              <button
                key={card.label}
                type="button"
                onClick={() => onOpenReport(result, card.tab)}
                className="flex cursor-pointer flex-col justify-between border-2 border-[#111111] bg-[#F7F6F2] p-3.5 text-left transition-all duration-150 hover:-translate-y-0.5 hover:bg-white dark:border-[#2C3240] dark:bg-[#191D27] dark:hover:border-[#3C4457] dark:hover:bg-[#1F2432]"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#111111]">
                    {card.label}
                  </span>
                  <StatusPill status={card.status} compact />
                </div>
                <div className="mt-2.5 truncate font-mono text-xs text-[#52524E]">
                  {card.detail}
                </div>
              </button>
            ))}
          </div>
        </div>

        {/* Honest Scope Note */}
        <ScopeNoticeCallout>{plan.scopeNote}</ScopeNoticeCallout>
      </div>

      {/* Clean Single Export Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t-2 border-[#111111] bg-[#F7F6F2] px-5 py-3">
        <span className="font-mono text-[11px] text-[#52524E]">
          Click any check card above to inspect raw technical records.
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
  onSelect: (row: DomainDiagnosticResult, tab?: DrawerTab) => void;
}) {
  const plan = useMemo(() => buildDomainActionPlan(row), [row]);
  const findings = useMemo(() => getRowFindings(row), [row]);
  const rowStatus = getModuleStatusForFocus(row, focus);

  const issueSubtext = useMemo(() => {
    if (focus === 'ssl') return formatSslMeta(row.ssl);
    if (focus === 'redirect') return formatRedirectMeta(row.redirect);
    if (focus === 'dns') return formatDnsMeta(row.dns);
    if (focus === 'email') return formatEmailMeta(row.emailAuth);
    if (focus === 'rdns') {
      const fcrdnsFails = row.dns.ptr.filter((p) => p.fcrdnsValid === false).length;
      if (fcrdnsFails > 0) return `${fcrdnsFails} FCrDNS mismatch`;
      const resolved = row.dns.ptr.filter((p) => p.hostnames.length > 0).length;
      return row.dns.ptr.length > 0
        ? `${resolved}/${row.dns.ptr.length} PTR resolved`
        : 'No IP for PTR';
    }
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
  }, [focus, plan.criticalCount, plan.warningCount, row]);

  const rowRail =
    rowStatus === 'FAIL'
      ? 'border-l-4 border-l-[#FF4D4D]'
      : rowStatus === 'WARN'
        ? 'border-l-4 border-l-[#FFD026]'
        : rowStatus === 'PASS'
          ? 'border-l-4 border-l-[#B7F52A]'
          : 'border-l-4 border-l-[#E5E5E0]';

  const visibleFindings = findings.slice(0, 2);
  const extraFindingsCount = Math.max(0, findings.length - visibleFindings.length);

  return (
    <tr
      onClick={() => onSelect(row, focus === 'overview' ? undefined : focusToDrawerTab(focus))}
      className="cursor-pointer bg-white align-middle transition-colors duration-100 hover:bg-[#B7F52A]/12"
    >
      <td className={`px-4 py-3.5 ${rowRail}`}>
        <div className="font-mono text-[13px] font-bold leading-snug tracking-tight text-[#111111]">
          {row.domain}
        </div>
        <div
          className={`mt-0.5 text-[11px] font-medium leading-tight ${
            rowStatus === 'FAIL'
              ? 'text-[#B91C1C]'
              : rowStatus === 'WARN'
                ? 'text-[#7A5600]'
                : 'text-[#52524E]'
          }`}
        >
          {issueSubtext}
        </div>
      </td>

      {focus === 'overview' && (
        <td className="px-3 py-3.5">
          <div className="inline-flex items-center gap-1.5">
            <span
              className={`inline-flex h-7 w-11 items-center justify-center border-2 border-[#111111] font-mono text-xs font-bold leading-none tabular-nums shadow-[2px_2px_0px_#111111] status-${row.overallStatus}`}
            >
              {row.score}
            </span>
            <span className="font-mono text-[11px] font-medium text-[#52524E]">/100</span>
          </div>
        </td>
      )}

      {(focus === 'dns' || focus === 'email') && (
        <td className="px-3 py-3.5">
          <StatusPill status={rowStatus} compact />
        </td>
      )}

      {focus === 'overview' && (
        <>
          <td className="px-3 py-3.5">
            <CheckMatrix row={row} onSelect={onSelect} />
          </td>
          <td className="px-3 py-3.5">
            {visibleFindings.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5">
                {visibleFindings.map((item) => (
                  <button
                    key={`${item.tab}-${item.label}`}
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelect(row, item.tab);
                    }}
                    className={`inline-flex h-6 max-w-[200px] cursor-pointer items-center gap-1.5 border px-2 font-mono text-[11px] font-medium leading-none transition-colors ${
                      item.severity === 'FAIL'
                        ? 'border-[#FF4D4D] bg-[#FF4D4D]/10 text-[#991B1B] hover:bg-[#FF4D4D]/20'
                        : 'border-[#D4A000] bg-[#FFD026]/20 text-[#6B4E00] hover:bg-[#FFD026]/35'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                        item.severity === 'FAIL' ? 'bg-[#FF4D4D]' : 'bg-[#D99B00]'
                      }`}
                    />
                    <span className="truncate">{item.label}</span>
                  </button>
                ))}
                {extraFindingsCount > 0 && (
                  <span className="inline-flex h-6 items-center border border-[#111111]/25 bg-[#F7F6F2] px-1.5 font-mono text-[10px] font-semibold text-[#52524E]">
                    +{extraFindingsCount} more
                  </span>
                )}
              </div>
            ) : (
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-[#2A2A28]">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#3F7A00]" aria-hidden="true" />
                <span>All 6 checks healthy</span>
              </span>
            )}
          </td>
        </>
      )}

      {focus === 'dns' && (
        <>
          <td className="px-3 py-3.5 font-mono text-xs">
            <div className="font-medium text-[#111111]">{row.dns.a[0] ?? 'None'}</div>
            {row.dns.a.length > 1 && (
              <div className="mt-0.5 text-[11px] leading-tight text-[#52524E]">
                +{row.dns.a.length - 1} more
              </div>
            )}
          </td>
          <td className="px-3 py-3.5 font-mono text-xs">
            <div className="font-semibold text-[#111111]">
              {row.dns.mailProvider ?? (row.dns.mx.length > 0 ? 'Custom MX' : 'No MX')}
            </div>
            <div className="mt-0.5 max-w-[200px] truncate text-[11px] leading-tight text-[#52524E]">
              {row.dns.mx[0]?.exchange ?? 'None'}
            </div>
          </td>
          <td className="px-3 py-3.5 font-mono text-xs">
            <div className="max-w-[180px] truncate text-[#111111]">{row.dns.ns[0] ?? 'None'}</div>
            <div className="mt-0.5 text-[11px] leading-tight text-[#52524E]">
              {row.dns.ns.length} active
            </div>
          </td>
          <td className="px-3 py-3.5">
            <StatusPill status={row.dns.ptr[0]?.status ?? 'UNAVAILABLE'} compact />
          </td>
        </>
      )}

      {focus === 'ssl' && (
        <>
          <td className="px-3 py-3.5">
            <StatusPill status={row.ssl.status} compact />
          </td>
          <td className="px-3 py-3.5 font-mono text-xs font-semibold tabular-nums text-[#111111]">
            {row.ssl.daysRemaining !== null ? `${row.ssl.daysRemaining}d` : 'N/A'}
          </td>
          <td className="px-3 py-3.5 font-mono text-xs">
            <div className="font-medium text-[#111111]">{row.ssl.protocol ?? 'N/A'}</div>
            <div className="mt-0.5 max-w-[210px] truncate text-[11px] leading-tight text-[#52524E]">
              {row.ssl.cipherName ?? 'N/A'}
            </div>
          </td>
          <td className="px-3 py-3.5 font-mono text-xs">
            {row.ssl.errorCode ? (
              <span className="font-semibold text-[#B91C1C]">{row.ssl.errorCode}</span>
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
          <td className="px-3 py-3.5">
            <StatusPill
              status={row.emailAuth.spf.status}
              label={`${row.emailAuth.spf.lookupCount}/10`}
              compact
            />
          </td>
          <td className="px-3 py-3.5 font-mono text-xs text-[#111111]">
            {row.emailAuth.spf.loopDetected ? 'Loop detected' : row.emailAuth.spf.allQualifier}
          </td>
          <td className="px-3 py-3.5">
            <StatusPill
              status={row.emailAuth.dmarc.status}
              label={`p=${row.emailAuth.dmarc.policy}`}
              compact
            />
          </td>
          <td className="px-3 py-3.5">
            <StatusPill
              status={row.emailAuth.dkim.status}
              label={
                row.emailAuth.dkim.keyBits
                  ? `${row.emailAuth.dkim.keyBits}b`
                  : row.emailAuth.dkim.tested
                    ? row.emailAuth.dkim.status
                    : 'UNTESTED'
              }
              compact
            />
          </td>
        </>
      )}

      {focus === 'rdns' && (
        <>
          <td className="px-3 py-3.5 font-mono text-xs text-[#111111]">
            {row.dns.ptr.length > 0 ? row.dns.ptr.map((p) => p.ip).join(', ') : 'No IPv4 found'}
          </td>
          <td className="max-w-[260px] truncate px-3 py-3.5 font-mono text-xs text-[#111111]">
            {row.dns.ptr.flatMap((p) => p.hostnames).join(', ') || 'No PTR record'}
          </td>
          <td className="px-3 py-3.5">
            <StatusPill status={row.dns.ptr[0]?.status ?? 'UNAVAILABLE'} compact />
          </td>
        </>
      )}

      {focus === 'redirect' && (
        <>
          <td className="px-3 py-3.5">
            <StatusPill status={row.redirect.status} compact />
          </td>
          <td className="px-3 py-3.5 font-mono text-xs tabular-nums text-[#111111]">
            {row.redirect.loopDetected
              ? 'Loop'
              : `${row.redirect.hopCount} ${row.redirect.hopCount === 1 ? 'hop' : 'hops'}`}
          </td>
          <td className="px-3 py-3.5 font-mono text-xs text-[#111111]">
            {row.redirect.upgradesToHttps ? 'HTTPS' : 'HTTP only'}
          </td>
          <td className="max-w-[240px] truncate px-3 py-3.5 font-mono text-[11px] text-[#52524E]">
            {row.redirect.finalUrl ?? row.redirect.error ?? 'Unavailable'}
          </td>
        </>
      )}

      <td className="px-4 py-3.5 text-right">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onSelect(row, focus === 'overview' ? undefined : focusToDrawerTab(focus));
          }}
          className="inline-flex h-8 w-[96px] cursor-pointer items-center justify-center gap-1.5 border-2 border-[#111111] bg-[#F7F6F2] font-mono text-[11px] font-bold uppercase leading-none text-[#111111] transition-colors hover:bg-[#B7F52A]"
        >
          <span>Inspect</span>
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
  const [dkimSelector, setDkimSelector] = useState('');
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
  const [elapsedMs, setElapsedMs] = useState(0);
  const [extraction, setExtraction] = useState<ExtractionResult>(EMPTY_EXTRACTION);
  const [pasteWarning, setPasteWarning] = useState<string | null>(null);
  const [quota, setQuota] = useState<QuotaState | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const abortRef = useRef<AbortController | null>(null);
  const coldStartTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const turnstileContainerRef = useRef<HTMLDivElement | null>(null);
  const turnstileWidgetIdRef = useRef<string | null>(null);
  const resultsSectionRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const shouldAutoScrollRef = useRef(false);
  const [hydratedMode, setHydratedMode] = useState<DiagnosticFocus | null>(null);

  const supportsDkim = defaultFocus === 'overview' || defaultFocus === 'email';

  // Sync default focus and hydrate mode-scoped state (never bleeding results across tools)
  useEffect(() => {
    setFocus(defaultFocus);
    setStatusFilter('ALL');
    setSearchQuery('');
    setSelectedDomain(null);
    setModalInitialTab(null);
    setErrorBanner(null);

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
        setExtraction(extractDomains(normalized, MAX_FREE_DOMAINS));
        setResults([]);
        setScanDurationMs(null);
        setTotalExpected(0);
        setHydratedMode(defaultFocus);
        return;
      }
    }

    const saved = readPersistedState(defaultFocus);
    if (saved) {
      setInput(saved.input);
      setExtraction(saved.input ? extractDomains(saved.input, MAX_FREE_DOMAINS) : EMPTY_EXTRACTION);
      setResults(saved.results);
      setScanDurationMs(saved.scanDurationMs);
      setTotalExpected(saved.totalExpected);
    } else {
      setInput('');
      setExtraction(EMPTY_EXTRACTION);
      setResults([]);
      setScanDurationMs(null);
      setTotalExpected(0);
    }
    setHydratedMode(defaultFocus);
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
  }, [resolvedSiteKey]);

  // Save scan results scoped to this specific tool mode (strictly after mode hydration matches)
  useEffect(() => {
    if (hydratedMode !== defaultFocus || scanning) return;
    writePersistedState(defaultFocus, {
      input,
      results,
      scanDurationMs,
      totalExpected,
    });
  }, [hydratedMode, defaultFocus, input, results, scanDurationMs, totalExpected, scanning]);

  // Cleanup active requests on unmount
  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (coldStartTimerRef.current) clearTimeout(coldStartTimerRef.current);
    };
  }, []);

  // Live elapsed timer while scanning so users always see active progress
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

  // Smoothly scroll to results once a fresh user-initiated scan yields results
  useEffect(() => {
    if (!shouldAutoScrollRef.current) return;
    const readyForScroll =
      (!scanning && results.length > 0) || (scanning && totalExpected > 1 && results.length > 0);
    if (!readyForScroll) return;

    shouldAutoScrollRef.current = false;
    const rafId = requestAnimationFrame(() => {
      scrollToResults();
    });
    return () => cancelAnimationFrame(rafId);
  }, [scanning, results.length, totalExpected, scrollToResults]);

  // Live 150ms debounced extraction using the shared domainExtractor engine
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

  // Hydrate live hourly/daily quota from GET /api/quota on mount (fails silently if unreachable)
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
        // Fail silently to fallback quota display
      }
    })();
    return () => controller.abort();
  }, [resolvedApiBase]);

  // Keep reset countdown fresh when quota is exhausted
  useEffect(() => {
    if (!quota) return;
    const effective = Math.min(quota.hour.remaining, quota.day.remaining);
    if (effective > 0) return;
    const interval = setInterval(() => {
      setNowMs(Date.now());
    }, 30_000);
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
  const canStartScan = !scanning && extraction.valid.length > 0 && !quotaExhausted;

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
      if (statusFilter !== 'ALL' && getModuleStatusForFocus(r, focus) !== statusFilter) {
        return false;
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
    } else if (event.type === 'result') {
      setResults((prev) => [...prev, event.data]);
    } else if (event.type === 'error') {
      setErrorBanner(`Could not check ${event.domain}: ${event.message}`);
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

  function handlePaste(e: ClipboardEvent<HTMLTextAreaElement>) {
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
        "Images and binary files aren't supported — paste domains, URLs, or text lists."
      );
      return;
    }

    const textFile = fileList[0];
    if (!textFile) return;

    e.preventDefault();
    if (textFile.size > MAX_INPUT_CHARS) {
      setPasteWarning(
        'That file exceeds the 50 KB limit — paste a smaller text or CSV list (up to 50 KB).'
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
      setPasteWarning('Could not read the pasted file. Try copying and pasting its text directly.');
    };
    reader.readAsText(textFile);
  }

  async function startScan(overrideInput?: string) {
    const rawPayload = overrideInput ?? input;
    const liveExtracted = extractDomains(rawPayload, MAX_FREE_DOMAINS);
    setExtraction(liveExtracted);

    if (liveExtracted.valid.length === 0) {
      setErrorBanner(
        'No valid public domains found. Include a TLD like .com or .io (company names alone cannot be scanned).'
      );
      return;
    }

    if (quotaExhausted) {
      return;
    }

    if (resolvedSiteKey && !turnstileToken) {
      setErrorBanner('Please complete the quick security check before starting your scan.');
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    shouldAutoScrollRef.current = true;

    setScanning(true);
    setColdStartNotice(false);
    setErrorBanner(null);
    setPasteWarning(null);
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
      if (canStartScan) {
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
    setExtraction(extractDomains(text, MAX_FREE_DOMAINS));
    setPasteWarning(null);
    void startScan(text);
  }

  function handleClear() {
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
    writePersistedState(defaultFocus, null);
  }

  const progressPct =
    totalExpected > 0 ? Math.min(100, Math.round((results.length / totalExpected) * 100)) : 0;

  return (
    <div className="space-y-6">
      {/* Scanner Input Card */}
      <div className="brutal-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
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
              className={`inline-flex h-7 items-center border-2 px-2.5 font-mono text-xs font-semibold leading-none tabular-nums transition-colors ${
                extraction.totalValidFound === 0
                  ? 'border-[#111111]/40 bg-[#F7F6F2] text-[#52524E] dark:border-[#2C3240] dark:bg-[#191D27] dark:text-[#94A3B8]'
                  : extraction.totalValidFound > MAX_FREE_DOMAINS
                    ? 'border-[#111111] bg-[#FF4D4D] text-white dark:border-[#FF5A5F] dark:bg-[#FF5A5F]/20 dark:text-[#FF8A8E]'
                    : 'border-[#111111] bg-[#B7F52A] text-[#111111] dark:border-[#2EE59D]/60 dark:bg-[#2EE59D]/15 dark:text-[#2EE59D]'
              }`}
            >
              {extraction.totalValidFound} / {MAX_FREE_DOMAINS} THIS SCAN
            </span>
            {extraction.totalValidFound > MAX_FREE_DOMAINS && (
              <button
                type="button"
                onClick={() => applyCleanInput(extraction.valid)}
                disabled={scanning}
                className="inline-flex h-7 cursor-pointer items-center border-2 border-[#111111] bg-[#FFD026] px-2.5 font-mono text-xs font-bold leading-none text-[#111111] transition-colors hover:bg-[#FFE066] disabled:opacity-50 dark:border-[#FF7A2F] dark:bg-[#FF7A2F]/20 dark:text-[#FFAE7A] dark:hover:bg-[#FF7A2F]/30"
              >
                Keep first {MAX_FREE_DOMAINS}
              </button>
            )}
            <button
              type="button"
              onClick={loadSampleBatch}
              disabled={scanning || quotaExhausted}
              className="inline-flex h-7 cursor-pointer items-center border-2 border-[#111111] bg-white px-2.5 font-mono text-xs font-semibold leading-none text-[#111111] transition-colors duration-150 hover:bg-[#B7F52A] disabled:cursor-not-allowed disabled:opacity-50 dark:border-[#2C3240] dark:bg-[#191D27] dark:text-[#E2E8F0] dark:hover:border-[#475066] dark:hover:bg-[#1F2432] dark:hover:text-white"
            >
              TRY EXAMPLE ({sampleDomains.length})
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
          onPaste={handlePaste}
          onKeyDown={handleKeyDown}
          placeholder={placeholder}
          spellCheck={false}
          className="mt-3 w-full resize-y border-2 border-[#111111] bg-[#F7F6F2] px-3.5 py-3 font-mono text-sm leading-relaxed text-[#111111] placeholder:text-[#52524E]/80 transition-colors focus:bg-white dark:border-[#2C3240] dark:bg-[#0E1016] dark:focus:border-[#FF7A2F] dark:focus:bg-[#11141C]"
        />

        {/* Adversarial Paste Warning Banner (Images / Binary / Oversized File) */}
        {pasteWarning && (
          <div
            role="alert"
            className="mt-2.5 flex items-center justify-between gap-2.5 border-2 border-[#111111] bg-[#FFD026] px-3 py-2 font-mono text-xs font-semibold text-[#111111] dark:border-[#FF7A2F] dark:bg-[#2A1B12] dark:text-[#FFD6B8]"
          >
            <span className="inline-flex items-center gap-2">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{pasteWarning}</span>
            </span>
            <button
              type="button"
              onClick={() => setPasteWarning(null)}
              aria-label="Dismiss paste warning"
              className="shrink-0 cursor-pointer p-0.5 opacity-80 transition-opacity hover:opacity-100"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Live 1-Line Extraction Diagnostic Status Bar */}
        {input.trim().length > 0 && (extraction.totalValidFound === 0 || hasCleanupInfo) && (
          <div
            role="status"
            aria-live="polite"
            className={`mt-2.5 flex flex-wrap items-center justify-between gap-2 border px-3 py-2 font-mono text-[11px] leading-snug ${
              extraction.totalValidFound === 0
                ? 'border-[#D97706]/50 bg-[#FEF3C7]/70 text-[#78350F] dark:border-[#F59E0B]/40 dark:bg-[#241B0E] dark:text-[#FCD34D]'
                : 'border-[#111111]/25 bg-[#F7F6F2] text-[#2A2A28] dark:border-[#2C3240] dark:bg-[#13161D] dark:text-[#CBD5E1]'
            }`}
          >
            <span>
              {extraction.totalValidFound === 0 ? (
                <>
                  0 valid domains found &middot; {extraction.ignoredLines.length}{' '}
                  {extraction.ignoredLines.length === 1 ? 'line' : 'lines'} ignored (domains need a
                  TLD like example.com &mdash; company names alone can&apos;t be scanned).
                </>
              ) : (
                <>
                  Ready: <strong>{extraction.valid.length}</strong>{' '}
                  {extraction.valid.length === 1 ? 'domain' : 'domains'}
                  {extraction.overflow.length > 0 && (
                    <> &middot; {extraction.overflow.length} over 10-domain cap</>
                  )}
                  {extraction.duplicatesRemoved > 0 && (
                    <>
                      {' '}
                      &middot; {extraction.duplicatesRemoved}{' '}
                      {extraction.duplicatesRemoved === 1 ? 'duplicate' : 'duplicates'} removed
                    </>
                  )}
                  {extraction.emailsExtracted > 0 && (
                    <>
                      {' '}
                      &middot; {extraction.emailsExtracted} extracted from{' '}
                      {extraction.emailsExtracted === 1 ? 'email' : 'emails'}
                    </>
                  )}
                  {extraction.ignoredLines.length > 0 && (
                    <>
                      {' '}
                      &middot; {extraction.ignoredLines.length} non-domain{' '}
                      {extraction.ignoredLines.length === 1 ? 'line' : 'lines'} ignored
                    </>
                  )}
                  {extraction.truncated && <> &middot; input capped at 50 KB</>}
                </>
              )}
            </span>

            {extraction.totalValidFound > 0 && (
              <button
                type="button"
                onClick={() => applyCleanInput(extraction.valid)}
                disabled={scanning}
                className="inline-flex h-6 shrink-0 cursor-pointer items-center gap-1 border border-[#111111]/40 bg-white px-2 font-mono text-[10px] font-bold uppercase tracking-wide text-[#111111] transition-colors hover:bg-[#B7F52A] disabled:opacity-50 dark:border-[#3C4457] dark:bg-[#191D27] dark:text-[#E2E8F0] dark:hover:border-[#FF7A2F] dark:hover:text-[#FF8E4D]"
              >
                <Sparkles className="h-3 w-3 shrink-0" aria-hidden="true" />
                <span>Clean input</span>
              </button>
            )}
          </div>
        )}

        {/* Pre-Flight Quota Warning (Exhausted or Exceeds Remaining Budget) */}
        {quota && (quotaExhausted || exceedsRemainingQuota) && (
          <div
            role="status"
            aria-live="polite"
            className={`mt-2.5 flex flex-wrap items-center justify-between gap-2 border-2 px-3 py-2 font-mono text-xs font-semibold ${
              quotaExhausted
                ? 'border-[#111111] bg-[#FF4D4D]/15 text-[#991B1B] dark:border-[#FF5A5F]/60 dark:bg-[#2A1215] dark:text-[#FCA5A5]'
                : 'border-[#111111] bg-[#FFD026]/25 text-[#6B4E00] dark:border-[#FF7A2F]/60 dark:bg-[#261A10] dark:text-[#FDBA74]'
            }`}
          >
            <span className="inline-flex items-center gap-2">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              {quotaExhausted ? (
                <span>
                  {isUnifiedDailyCap
                    ? `Free daily limit reached (${quota.day.limit}/day)`
                    : limitingQuotaWindow === 'day'
                      ? 'Daily limit reached'
                      : 'Hourly limit reached'}{' '}
                  &mdash; resets in{' '}
                  {limitingResetAt ? formatResetCountdown(limitingResetAt, nowMs) : 'soon'}.{' '}
                  <a
                    href="/domain-monitoring"
                    className="underline decoration-2 underline-offset-4 hover:opacity-80"
                  >
                    Need 25&ndash;150+ domains? View plans &rarr;
                  </a>
                </span>
              ) : (
                <span>
                  You have {effectiveRemainingQuota}{' '}
                  {effectiveRemainingQuota === 1 ? 'check' : 'checks'} left{' '}
                  {limitingQuotaWindow === 'day' ? 'today' : 'this hour'} &mdash; trim to{' '}
                  {effectiveRemainingQuota} or wait for reset
                </span>
              )}
            </span>

            {!quotaExhausted && effectiveRemainingQuota !== null && effectiveRemainingQuota > 0 && (
              <button
                type="button"
                onClick={() =>
                  applyCleanInput(extraction.valid.slice(0, effectiveRemainingQuota))
                }
                disabled={scanning}
                className="inline-flex h-6 shrink-0 cursor-pointer items-center border-2 border-[#111111] bg-white px-2.5 font-mono text-[11px] font-bold text-[#111111] transition-colors hover:bg-[#B7F52A] disabled:opacity-50 dark:border-[#FF7A2F] dark:bg-[#191D27] dark:text-[#FFAE7A] dark:hover:bg-[#FF7A2F]/20"
              >
                Keep first {effectiveRemainingQuota}
              </button>
            )}
          </div>
        )}

        {supportsDkim && (
          <div className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-2.5">
            <label
              htmlFor="dkim-selector-input"
              className="shrink-0 font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]"
            >
              Optional DKIM Selector
            </label>
            <input
              id="dkim-selector-input"
              type="text"
              value={dkimSelector}
              onChange={(e) => setDkimSelector(e.target.value)}
              placeholder="e.g. google, selector1, s1"
              spellCheck={false}
              className="h-8 w-full border-2 border-[#111111] bg-[#F7F6F2] px-2.5 font-mono text-xs text-[#111111] placeholder:text-[#52524E]/75 transition-colors focus:bg-white sm:w-56 dark:border-[#2C3240] dark:bg-[#0E1016] dark:focus:border-[#FF7A2F] dark:focus:bg-[#11141C]"
            />
            <span className="font-mono text-[11px] text-[#52524E]">
              Leave blank if unknown (marked Not Tested, never Fail).
            </span>
          </div>
        )}

        {resolvedSiteKey && (
          <div className="mt-3.5">
            <div ref={turnstileContainerRef} />
          </div>
        )}

        <div className="mt-4 flex flex-col gap-3.5 border-t border-[#111111]/12 pt-4 lg:flex-row lg:items-center lg:justify-between dark:border-white/10">
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => void startScan()}
              disabled={!canStartScan}
              className="brutal-btn brutal-btn-primary h-11 px-5 text-sm uppercase tracking-wide disabled:cursor-not-allowed disabled:opacity-50"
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

            {/* Live Hourly / Daily Quota Pill (Separate from Per-Scan Batch Cap) */}
            <span
              className={`inline-flex min-h-9 items-center gap-2 border-2 px-3 py-1.5 font-mono text-[11px] font-semibold leading-none tabular-nums ${
                quotaExhausted
                  ? 'border-[#FF4D4D] bg-[#FF4D4D]/12 text-[#991B1B] dark:border-[#FF5A5F]/60 dark:bg-[#2A1215] dark:text-[#FCA5A5]'
                  : effectiveRemainingQuota !== null && effectiveRemainingQuota <= 5
                    ? 'border-[#D97706] bg-[#FFD026]/20 text-[#6B4E00] dark:border-[#FF7A2F]/60 dark:bg-[#261A10] dark:text-[#FDBA74]'
                    : 'border-[#111111]/25 bg-[#F7F6F2] text-[#2A2A28] dark:border-[#2C3240] dark:bg-[#191D27] dark:text-[#CBD5E1]'
              }`}
            >
              <span
                aria-hidden="true"
                className={`h-2 w-2 shrink-0 rounded-full ${
                  quotaExhausted
                    ? 'bg-[#FF4D4D]'
                    : effectiveRemainingQuota !== null && effectiveRemainingQuota <= 5
                      ? 'bg-[#F59E0B] dark:bg-[#FF7A2F]'
                      : 'bg-[#3F7A00] dark:bg-[#2EE59D]'
                }`}
              />
              {quota ? (
                isUnifiedDailyCap ? (
                  <span>
                    {effectiveRemainingQuota} / {quota.day.limit} free checks left today
                  </span>
                ) : (
                  <span>
                    {quota.hour.remaining} / {quota.hour.limit} left this hour &middot;{' '}
                    {quota.day.remaining} / {quota.day.limit} today
                  </span>
                )
              ) : (
                <span>Free: 10 checks/day</span>
              )}
            </span>
          </div>

          <div className="flex flex-col gap-1 font-mono text-[11px] leading-relaxed text-[#52524E] lg:items-end lg:text-right dark:text-[#94A3B8]">
            <div>
              Up to {MAX_FREE_DOMAINS} domains per scan (numbered lists, URLs &amp; emails
              auto-cleaned; company names without a TLD like .com won&apos;t scan).
            </div>
            <div>
              Need unbranded PDF reports or continuous domain monitoring?{' '}
              <a
                href="/domain-monitoring"
                className="font-semibold text-[#111111] underline decoration-[#111111]/40 decoration-2 underline-offset-4 transition-colors hover:decoration-[#111111] dark:text-[#F3F5F8] dark:decoration-[#FF7A2F]/60 dark:hover:text-[#FF8E4D] dark:hover:decoration-[#FF7A2F]"
              >
                View plans &rarr;
              </a>
            </div>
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

        {/* Live Scanning Progress Bar */}
        {scanning && (
          <div
            role="status"
            aria-live="polite"
            className="mt-4 border-2 border-[#111111] border-l-4 border-l-[#FFD026] bg-[#F7F6F2] px-3.5 py-2.5 dark:border-[#2C3240] dark:border-l-[#FF7A2F] dark:bg-[#191D27]"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs font-semibold">
              <span className="inline-flex items-center gap-2 text-[#111111]">
                <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />
                <span>
                  {totalExpected > 1
                    ? `CHECKING ${results.length} OF ${totalExpected} DOMAINS`
                    : 'RUNNING LIVE DIAGNOSTICS...'}
                </span>
              </span>
              <span className="tabular-nums text-[#52524E]">
                {(elapsedMs / 1000).toFixed(1)}s
                {totalExpected > 1 ? ` · ${progressPct}%` : ''}
              </span>
            </div>
            {totalExpected > 0 && (
              <div className="mt-2 h-2.5 w-full border-2 border-[#111111] bg-white dark:border-[#2C3240] dark:bg-[#0E1016]">
                <div
                  className="h-full bg-[#B7F52A] transition-all duration-150"
                  style={{ width: `${Math.max(results.length === 0 ? 12 : progressPct, 12)}%` }}
                />
              </div>
            )}
          </div>
        )}

        {/* Clear Completion Banner with Jump-to-Results Action */}
        {!scanning && results.length > 0 && !errorBanner && (
          <div
            role="status"
            aria-live="polite"
            className="mt-4 flex flex-col gap-2.5 border-2 border-[#111111] border-l-4 border-l-[#B7F52A] bg-[#F7F6F2] px-3.5 py-2.5 sm:flex-row sm:items-center sm:justify-between dark:border-[#2C3240] dark:border-l-[#2EE59D] dark:bg-[#191D27]"
          >
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <CheckCircle2
                className="h-4 w-4 shrink-0 text-[#3F7A00] dark:text-[#2EE59D]"
                aria-hidden="true"
              />
              <span className="font-bold uppercase text-[#111111]">Scan Complete</span>
              <span className="text-[#52524E]">
                &middot; {results.length} domain{results.length === 1 ? '' : 's'} checked
                {scanDurationMs !== null
                  ? ` in ${(scanDurationMs / 1000).toFixed(2)}s`
                  : results[0]
                    ? ` in ${(results[0].durationMs / 1000).toFixed(2)}s`
                    : ''}
              </span>
            </div>
            <button
              type="button"
              onClick={scrollToResults}
              className="inline-flex h-8 shrink-0 cursor-pointer items-center justify-center gap-1.5 border-2 border-[#111111] bg-white px-3 font-mono text-[11px] font-bold uppercase leading-none text-[#111111] transition-colors hover:bg-[#B7F52A] dark:border-[#3C4457] dark:bg-[#13161D] dark:text-[#F3F5F8] dark:hover:border-[#FF7A2F] dark:hover:bg-[#1F2432] dark:hover:text-[#FF8E4D]"
            >
              <span>View Results</span>
              <ArrowDown className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            </button>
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

      {/* Results Anchor Container (Auto-Scroll Target Below Sticky Header) */}
      <div ref={resultsSectionRef} className="scroll-mt-24 space-y-5">
        {/* Instant Live Scanning Skeleton Card (Eliminates Dead-Air Uncertainty) */}
        {scanning && results.length === 0 && (
          <div
            role="status"
            aria-live="polite"
            className="brutal-card results-reveal-enter border-l-[6px] border-l-[#FFD026] p-5 sm:p-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <Loader2
                  className="h-5 w-5 shrink-0 animate-spin text-[#111111] dark:text-[#FF8E4D]"
                  aria-hidden="true"
                />
                <span className="font-display text-lg font-bold text-[#111111] sm:text-xl">
                  Running live protocol checks...
                </span>
              </div>
              <span className="font-mono text-xs font-semibold tabular-nums text-[#52524E]">
                {(elapsedMs / 1000).toFixed(1)}s elapsed
              </span>
            </div>
            <p className="mt-1.5 font-mono text-xs text-[#52524E]">
              Querying live public resolvers and network endpoints directly — results will appear
              automatically as soon as checks finish.
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              {SCANNING_STEPS_BY_FOCUS[focus].map((stepLabel) => (
                <span
                  key={stepLabel}
                  className="inline-flex h-7 items-center gap-1.5 border border-[#111111]/30 bg-[#F7F6F2] px-2.5 font-mono text-[11px] font-semibold text-[#2A2A28] dark:border-[#2C3240] dark:bg-[#191D27] dark:text-[#CBD5E1]"
                >
                  <span
                    aria-hidden="true"
                    className="h-1.5 w-1.5 animate-pulse rounded-full bg-[#FFD026] dark:bg-[#FF7A2F]"
                  />
                  <span>{stepLabel}</span>
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Single-Site Report: Full Health Dashboard on overview, Specialized View on Tool Modes */}
        {results.length === 1 && !scanning && (
          <div className="results-reveal-enter space-y-4">
            {focus === 'overview' ? (
              <SingleSiteReport
                result={results[0]!}
                copiedMarkdown={copiedMarkdown}
                pdfPanelOpen={pdfPanelOpen}
                onTogglePdf={() => setPdfPanelOpen((prev) => !prev)}
                onDownloadCsv={() => downloadCsvReport(results)}
                onCopySummary={handleCopyMarkdown}
                onOpenReport={handleSelectRow}
              />
            ) : (
              <FocusedSingleReport
                result={results[0]!}
                focus={focus}
                copiedMarkdown={copiedMarkdown}
                pdfPanelOpen={pdfPanelOpen}
                onTogglePdf={() => setPdfPanelOpen((prev) => !prev)}
                onDownloadCsv={() => downloadCsvReport(results)}
                onCopySummary={handleCopyMarkdown}
                onOpenReport={handleSelectRow}
              />
            )}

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
                ? 'bg-[#111111] text-white shadow-[3px_3px_0px_#B7F52A] dark:border-[#FF7A2F]'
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
                ? 'bg-[#B7F52A] text-[#111111] shadow-[3px_3px_0px_#111111] dark:bg-[#2EE59D] dark:text-[#061811]'
                : 'bg-white text-[#111111] hover:bg-[#B7F52A]/25 dark:hover:bg-[#2EE59D]/15'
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
        <div className="brutal-card results-reveal-enter overflow-hidden">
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
                      ? 'bg-[#111111] text-[#B7F52A] dark:border-[#FF7A2F]'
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
            <div className="flex flex-col gap-2.5 border-b-2 border-[#111111] bg-white px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="font-mono text-xs text-[#52524E]">
                Showing <strong className="text-[#111111]">{displayedResults.length}</strong> of{' '}
                <strong className="text-[#111111]">{results.length}</strong> domains
                {scanDurationMs !== null ? ` · ${(scanDurationMs / 1000).toFixed(1)}s` : ''}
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
                    className="h-8 border-2 border-[#111111] bg-[#F7F6F2] px-2.5 font-mono text-xs font-semibold text-[#111111] focus:bg-white focus:outline-none"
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
                  <th className="w-[22%] px-4 py-3">Domain</th>
                  {focus === 'overview' && <th className="w-[10%] px-3 py-3">Score</th>}
                  {(focus === 'dns' || focus === 'email') && (
                    <th className="w-[10%] px-3 py-3">Status</th>
                  )}
                  {focus === 'overview' && (
                    <>
                      <th className="w-[29%] px-3 py-3">Checks</th>
                      <th className="w-[29%] px-3 py-3">Top Findings</th>
                    </>
                  )}
                  {focus === 'dns' && (
                    <>
                      <th className="px-3 py-3">Server IP (A)</th>
                      <th className="px-3 py-3">Mail Provider / MX</th>
                      <th className="px-3 py-3">Nameservers</th>
                      <th className="px-3 py-3">Reverse DNS</th>
                    </>
                  )}
                  {focus === 'ssl' && (
                    <>
                      <th className="px-3 py-3">Status</th>
                      <th className="px-3 py-3">Validity</th>
                      <th className="px-3 py-3">Protocol / Cipher</th>
                      <th className="px-3 py-3">Chain / Error</th>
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
                      <th className="px-3 py-3">Hops</th>
                      <th className="px-3 py-3">HTTPS</th>
                      <th className="px-3 py-3">Final URL</th>
                    </>
                  )}
                  <th className="w-[10%] px-4 py-3 text-right">Report</th>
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

      </div>

      {/* Automated Monitoring Waitlist Bar */}
      <WaitlistBar webhookUrl={resolvedWebhook} source={`scanner-${defaultFocus}`} compact />

      {/* Full-Screen / Centered Inspection Modal Overlay */}
      <ResultDrawer
        result={selectedResult}
        allResults={displayedResults}
        initialTab={modalInitialTab ?? focusToDrawerTab(focus)}
        openTechnical={modalInitialTab !== null || focus !== 'overview'}
        onSelectResult={handleSelectRow}
        onClose={handleCloseModal}
      />
    </div>
  );
}
