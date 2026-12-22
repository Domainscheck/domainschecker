import { memo, useCallback, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  Copy,
  Download,
  FileText,
  Lock,
  Mail,
  Network,
  RefreshCw,
  Route,
  Server,
  Share2,
} from 'lucide-react';
import type {
  CheckStatus,
  DiagnosticFocus,
  DomainDiagnosticResult,
} from '../../types/diagnostics';
import { CopyFixBriefButton, FixRecordBlock, ScopeNoticeCallout } from './FixRecordBlock';
import {
  buildDomainActionPlan,
  compareScanResults,
  getActionItemsForFocus,
  type ActionItem,
} from './remediation';
import type { DrawerTab } from './ResultDrawer';
import { StatusPill } from './StatusPill';

export type SpecializedFocus = Exclude<DiagnosticFocus, 'overview'>;

interface FocusedSingleReportProps {
  result: DomainDiagnosticResult;
  previousResult?: DomainDiagnosticResult | null;
  isScanning?: boolean;
  focus: SpecializedFocus;
  copiedMarkdown: boolean;
  pdfPanelOpen: boolean;
  onRecheck?: (domain: string) => void;
  onTogglePdf: () => void;
  onDownloadCsv: () => void;
  onCopySummary: () => void;
  onOpenReport: (row: DomainDiagnosticResult, tab?: DrawerTab) => void;
}

export function getModuleStatusForFocus(
  row: DomainDiagnosticResult,
  focus: DiagnosticFocus
): CheckStatus {
  switch (focus) {
    case 'ssl':
      return row.ssl.status;
    case 'redirect':
      return row.redirect.status;
    case 'dns':
      return row.dns.status;
    case 'email':
      return row.emailAuth.status;
    case 'rdns': {
      if (row.dns.ptr.length === 0) return 'UNAVAILABLE';
      if (row.dns.ptr.some((p) => p.status === 'FAIL')) return 'FAIL';
      if (row.dns.ptr.some((p) => p.status === 'WARN')) return 'WARN';
      if (row.dns.ptr.every((p) => p.status === 'PASS')) return 'PASS';
      return 'UNAVAILABLE';
    }
    case 'overview':
    default:
      return row.overallStatus;
  }
}

function railClassForStatus(status: CheckStatus): string {
  switch (status) {
    case 'FAIL':
      return 'border-l-[6px] border-l-[#C81E1E] dark:border-l-[#DC2626]';
    case 'WARN':
      return 'border-l-[6px] border-l-[#D49B00] dark:border-l-[#F5C423]';
    case 'PASS':
      return 'border-l-[6px] border-l-[#B7F52A] dark:border-l-[#B7F52A]';
    default:
      return 'border-l-[6px] border-l-[#73736D] dark:border-l-[#6B6A62]';
  }
}

function formatConnectionStateLabel(
  state: DomainDiagnosticResult['ssl']['connectionState']
): string {
  switch (state) {
    case 'connected':
      return 'TLS CONNECTED (PORT 443)';
    case 'dns_failed':
      return 'DNS RESOLUTION FAILED';
    case 'blocked_private_ip':
      return 'PRIVATE IP BLOCKED (SSRF GUARD)';
    case 'connection_refused':
      return 'PORT 443 REFUSED';
    case 'timeout':
      return 'HANDSHAKE TIMEOUT';
    case 'handshake_failed':
      return 'HANDSHAKE FAILED';
    default:
      return 'PORT 443 SNI';
  }
}

function formatProtocolProbe(
  state: 'supported' | 'unsupported' | 'untested' | undefined
): string {
  if (state === 'supported') return 'Supported';
  if (state === 'unsupported') return 'Not supported';
  return 'Not probed';
}

function formatWwwConsistency(
  mode: NonNullable<DomainDiagnosticResult['redirect']['redirectConfig']>['wwwConsistency']
): string {
  switch (mode) {
    case 'canonical_www':
      return 'Canonical www';
    case 'canonical_apex':
      return 'Canonical apex';
    case 'mixed':
      return 'Cross-host';
    default:
      return 'Unchanged';
  }
}

const ExportFooter = memo(function ExportFooter({
  domain,
  hint,
  copiedMarkdown,
  pdfPanelOpen,
  isScanning,
  onRecheck,
  onTogglePdf,
  onDownloadCsv,
  onCopySummary,
}: {
  domain: string;
  hint: string;
  copiedMarkdown: boolean;
  pdfPanelOpen: boolean;
  isScanning?: boolean;
  onRecheck?: (domain: string) => void;
  onTogglePdf: () => void;
  onDownloadCsv: () => void;
  onCopySummary: () => void;
}) {
  const [copiedLink, setCopiedLink] = useState(false);

  const handleShare = useCallback(async () => {
    if (typeof window === 'undefined') return;
    try {
      const url = new URL(window.location.href);
      url.search = '';
      url.searchParams.set('domain', domain);
      await navigator.clipboard.writeText(url.toString());
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  }, [domain]);

  return (
    <div className="flex flex-wrap items-center justify-between gap-2.5 border-t-2 border-[#111111] bg-[#F7F6F2] px-5 py-3 dark:border-[#353530] dark:bg-[#232320]">
      <span className="text-xs text-[#52524E]">{hint}</span>
      <div className="flex flex-wrap items-center gap-2">
        {onRecheck && (
          <button
            type="button"
            disabled={isScanning}
            onClick={() => onRecheck(domain)}
            className="brutal-btn brutal-btn-primary h-9 px-3 text-xs"
          >
            <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Run check again</span>
          </button>
        )}
        <button
          type="button"
          onClick={() => void handleShare()}
          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
        >
          {copiedLink ? (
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
          onClick={onTogglePdf}
          className={`brutal-btn h-9 px-3 text-xs ${
            pdfPanelOpen ? 'brutal-btn-dark' : 'brutal-btn-secondary'
          }`}
        >
          <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Export PDF</span>
        </button>
        <button
          type="button"
          onClick={onDownloadCsv}
          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
        >
          <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>CSV</span>
        </button>
        <button
          type="button"
          onClick={onCopySummary}
          className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
        >
          {copiedMarkdown ? (
            <>
              <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Copy findings</span>
            </>
          )}
        </button>
      </div>
    </div>
  );
});

const ScopedActionList = memo(function ScopedActionList({
  items,
}: {
  items: readonly ActionItem[];
}) {
  if (items.length === 0) return null;
  return (
    <div className="mt-5 space-y-3 border-t border-[#111111]/12 pt-5 dark:border-white/10">
      <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
        What to fix ({items.length})
      </div>
      {items.map((item) => (
        <div
          key={item.id}
          className={`border-2 border-[#111111] bg-white p-4 dark:border-[#353530] dark:bg-[#1A1A18] ${
            item.severity === 'FAIL'
              ? 'border-l-[6px] border-l-[#C81E1E]'
              : item.severity === 'WARN'
                ? 'border-l-[6px] border-l-[#D49B00]'
                : 'border-l-[6px] border-l-[#52524E]'
          }`}
        >
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill status={item.severity} label={item.actionNeeded} compact />
            <h3 className="text-sm font-bold leading-snug text-[#111111] sm:text-base">
              {item.title}
            </h3>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[#2A2A28] sm:text-sm">
            <strong className="font-semibold text-[#111111]">What happened:</strong>{' '}
            {item.description}
          </p>
          <p className="mt-1 text-xs leading-relaxed text-[#2A2A28] sm:text-sm">
            <strong className="font-semibold text-[#111111]">Why it matters:</strong>{' '}
            {item.whyItMatters ?? item.impact}
          </p>
          <p className="mt-1.5 text-xs leading-relaxed text-[#111111] sm:text-sm">
            <strong className="font-semibold">What to do:</strong> {item.fix}
          </p>
          {item.fixRecord && <FixRecordBlock fixRecord={item.fixRecord} />}
          {item.manualSteps && item.manualSteps.length > 0 && (
            <ol className="mt-2.5 list-decimal space-y-1 pl-5 text-xs leading-relaxed text-[#2A2A28]">
              {item.manualSteps.map((step, idx) => (
                <li key={idx}>{step}</li>
              ))}
            </ol>
          )}
          <p className="mt-2 text-xs text-[#52524E]">
            <strong className="text-[#111111]">How to verify:</strong> {item.verifyStep}
          </p>
          <details className="dc-disclosure mt-2.5 border border-[#111111]/20 bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#232320]">
            <summary className="flex min-h-[34px] cursor-pointer items-center justify-between gap-2 px-3 py-1.5 font-mono text-[11px] font-semibold text-[#2A2A28]">
              <span>Technical evidence</span>
              <ChevronDown className="dc-chevron h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            </summary>
            <div className="space-y-1 border-t border-[#111111]/12 px-3 py-2 font-mono text-[11px] text-[#52524E]">
              <div className="text-[#111111]">{item.technicalName}</div>
              {item.technicalDetails.map((d, idx) => (
                <div key={idx} className="break-all">
                  &bull; {d}
                </div>
              ))}
            </div>
          </details>
        </div>
      ))}
    </div>
  );
});

export const FocusedSingleReport = memo(function FocusedSingleReport({
  result,
  previousResult = null,
  isScanning = false,
  focus,
  copiedMarkdown,
  pdfPanelOpen,
  onRecheck,
  onTogglePdf,
  onDownloadCsv,
  onCopySummary,
  onOpenReport,
}: FocusedSingleReportProps) {
  const moduleStatus = getModuleStatusForFocus(result, focus);
  const borderAccent = railClassForStatus(moduleStatus);
  const scopedFixes = useMemo(
    () => getActionItemsForFocus(buildDomainActionPlan(result), focus),
    [result, focus]
  );
  const comparison = useMemo(
    () =>
      previousResult && previousResult.domain === result.domain
        ? compareScanResults(previousResult, result)
        : null,
    [previousResult, result]
  );
  const comparisonBanner = comparison ? (
    <div
      role="status"
      className="mt-4 border-2 border-[#111111] bg-[#B7F52A]/25 px-3.5 py-2.5 text-xs text-[#111111] dark:border-[#B7F52A]/50 dark:bg-[#B7F52A]/10 dark:text-[#F5F4EF]"
    >
      {comparison.hasChanges ? (
        <span>
          <strong>Compared with previous check:</strong> {comparison.resolved.length} fixed,{' '}
          {comparison.introduced.length} new, {comparison.remainingCount} still open.
        </span>
      ) : (
        <span>
          <strong>Compared with previous check:</strong> No changes detected yet.
        </span>
      )}
    </div>
  ) : null;

  /* ========================================================================
     1. SSL / TLS SPECIALIZED REPORT
     ======================================================================== */
  if (focus === 'ssl') {
    const ssl = result.ssl;
    const headline =
      ssl.status === 'PASS'
        ? ssl.daysRemaining !== null
          ? `Valid ${ssl.protocol ?? 'TLS'} certificate (${ssl.daysRemaining} days remaining)`
          : 'Valid and trusted TLS certificate'
        : ssl.status === 'WARN'
          ? ssl.daysRemaining !== null && ssl.daysRemaining <= 30
            ? `Certificate expires in ${ssl.daysRemaining} days`
            : 'TLS configuration has a warning'
          : ssl.status === 'UNAVAILABLE'
            ? `TLS handshake unavailable (${ssl.errorCode ?? ssl.connectionState ?? 'UNAVAILABLE'})`
            : `SSL/TLS check failed (${ssl.errorCode ?? 'INVALID_CERT'})`;

    return (
      <div className={`brutal-card overflow-hidden ${borderAccent}`}>
        <div className="p-5 sm:p-6">
          {/* Header */}
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill status={ssl.status} />
                <span className="inline-flex items-center gap-1.5 font-mono text-sm font-bold tracking-tight text-[#111111]">
                  <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{result.domain}</span>
                </span>
                <span className="inline-flex h-6 items-center border border-[#111111]/30 bg-[#F7F6F2] px-2 font-mono text-[11px] font-semibold leading-none text-[#52524E] dark:border-[#353530] dark:bg-[#232320] dark:text-[#9B9A92]">
                  {formatConnectionStateLabel(ssl.connectionState)}
                </span>
                {ssl.renewalUrgency === 'critical' && (
                  <span className="brutal-badge-compact status-FAIL">RENEW URGENT (&le;14D)</span>
                )}
                {ssl.renewalUrgency === 'warning' && (
                  <span className="brutal-badge-compact status-WARN">RENEW SOON (&le;30D)</span>
                )}
                <span className="font-mono text-[11px] tabular-nums text-[#52524E]">
                  {(ssl.durationMs / 1000).toFixed(2)}s
                </span>
              </div>

              <h2 className="mt-3 text-xl font-bold leading-snug tracking-tight text-[#111111] sm:text-2xl">
                {headline}
              </h2>
              {ssl.notes.length > 0 && (
                <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-[#2A2A28]">
                  {ssl.notes[0]}
                </p>
              )}
            </div>

            <div className="flex shrink-0 flex-wrap items-center gap-2">
              <CopyFixBriefButton result={result} focus="ssl" />
              <button
                type="button"
                onClick={() => onOpenReport(result, 'ssl')}
                className="brutal-btn brutal-btn-secondary h-10 px-4 text-xs uppercase tracking-wide"
              >
                <span>Raw SSL &amp; Full Report</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>
            </div>
          </div>

          {/* Explicit Error Banner when Handshake/Verification Failed */}
          {(ssl.errorCode || ssl.authorizationError) && (
            <div className="mt-4 flex items-start gap-2.5 border-2 border-[#111111] bg-[#FF4D4D]/10 p-3.5 font-mono text-xs text-[#991B1B] dark:border-[#F85149]/55 dark:text-[#FCA5A5]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div className="space-y-1">
                <div className="font-bold uppercase">
                  Error Code: {ssl.errorCode ?? ssl.authorizationError}
                </div>
                {ssl.error && <div>{ssl.error}</div>}
              </div>
            </div>
          )}

          {/* 4 SSL KPI Tiles */}
          <div className="mt-5 grid gap-3 border-t border-[#111111]/12 pt-5 sm:grid-cols-2 lg:grid-cols-4 dark:border-white/10">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                Validity &amp; Expiry
              </div>
              <div className="mt-2 font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                {ssl.daysRemaining !== null
                  ? ssl.daysRemaining <= 0
                    ? 'Expired'
                    : `${ssl.daysRemaining}d`
                  : 'N/A'}
              </div>
              <div className="mt-1.5 font-mono text-[11px] text-[#52524E]">
                {ssl.validTo ? `Expires ${ssl.validTo.slice(0, 10)}` : 'No expiry date returned'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                Trust Chain
              </div>
              <div className="mt-2 flex items-center justify-between gap-2">
                <span className="font-display text-2xl font-bold leading-none text-[#111111]">
                  {ssl.connectionState !== 'connected'
                    ? 'N/A'
                    : ssl.chainValid
                      ? 'Verified'
                      : 'Invalid'}
                </span>
                <span className="font-mono text-xs font-semibold tabular-nums text-[#52524E]">
                  {ssl.chainLength} cert{ssl.chainLength === 1 ? '' : 's'}
                </span>
              </div>
              <div className="mt-1.5 font-mono text-[11px] text-[#52524E]">
                {ssl.authorized ? 'CA store authorized' : 'Not authorized by trust store'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                Protocol &amp; Cipher
              </div>
              <div className="mt-2 font-display text-2xl font-bold leading-none text-[#111111]">
                {ssl.protocol ?? 'N/A'}
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-[#52524E]" title={ssl.cipherStandardName ?? ssl.cipherName ?? undefined}>
                {ssl.cipherStandardName ?? ssl.cipherName ?? 'No cipher negotiated'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                TLS Version Probes
              </div>
              <div className="mt-2 space-y-1 font-mono text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#52524E]">TLS 1.3</span>
                  <span className="font-semibold text-[#111111]">
                    {formatProtocolProbe(ssl.supportedProtocols?.tls13)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#52524E]">TLS 1.2</span>
                  <span className="font-semibold text-[#111111]">
                    {formatProtocolProbe(ssl.supportedProtocols?.tls12)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2 text-[11px] text-[#52524E]">
                  <span>TLS 1.0 / 1.1</span>
                  <span>
                    {ssl.supportedProtocols?.tls10 === 'supported' ||
                    ssl.supportedProtocols?.tls11 === 'supported'
                      ? 'Supported (weak)'
                      : 'Not actively probed'}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Certificate Identity Details */}
          <div className="mt-5 grid gap-4 border-t border-[#111111]/12 pt-5 lg:grid-cols-2 dark:border-white/10">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-4 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                Certificate Identity
              </div>
              <dl className="mt-2.5 space-y-2">
                <div>
                  <dt className="text-[10px] uppercase text-[#52524E]">Subject</dt>
                  <dd className="mt-0.5 break-all font-semibold text-[#111111]">
                    {ssl.subject ?? 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-[#52524E]">Issuer</dt>
                  <dd className="mt-0.5 break-all font-semibold text-[#111111]">
                    {ssl.issuer ?? 'Unavailable'}
                  </dd>
                </div>
                {ssl.edgeProvider && (
                  <div>
                    <dt className="text-[10px] uppercase text-[#52524E]">Edge Proxy Detected</dt>
                    <dd className="mt-0.5 font-semibold text-[#111111]">{ssl.edgeProvider}</dd>
                  </div>
                )}
                <div className="grid grid-cols-2 gap-3 pt-1">
                  <div>
                    <dt className="text-[10px] uppercase text-[#52524E]">Valid From</dt>
                    <dd className="mt-0.5 tabular-nums text-[#2A2A28]">
                      {ssl.validFrom ? ssl.validFrom.slice(0, 10) : 'N/A'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[10px] uppercase text-[#52524E]">Valid To</dt>
                    <dd className="mt-0.5 tabular-nums text-[#2A2A28]">
                      {ssl.validTo ? ssl.validTo.slice(0, 10) : 'N/A'}
                    </dd>
                  </div>
                </div>
              </dl>
            </div>

            {/* Subject Alternative Names (SANs) — Expandable */}
            <details className="dc-disclosure border-2 border-[#111111] bg-[#F7F6F2] p-4 dark:border-[#353530] dark:bg-[#232320]">
              <summary className="flex cursor-pointer items-center justify-between gap-2 font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                <span>Covered web addresses (SANs: {ssl.sanCount} total)</span>
                <ChevronDown className="dc-chevron h-4 w-4 shrink-0" aria-hidden="true" />
              </summary>
              {ssl.sans.length > 0 ? (
                <>
                  <div className="mt-3 flex flex-wrap gap-1.5 font-mono text-[11px]">
                    {ssl.sans.map((san) => (
                      <span
                        key={san}
                        className="border border-[#111111]/30 bg-white px-2 py-0.5 text-[#111111] dark:border-[#353530] dark:bg-[#1A1A18]"
                      >
                        {san}
                      </span>
                    ))}
                  </div>
                  {ssl.sanCount > ssl.sans.length && (
                    <p className="mt-2 font-mono text-[10px] text-[#52524E]">
                      Showing first {ssl.sans.length} of {ssl.sanCount} SAN entries returned by the
                      API.
                    </p>
                  )}
                </>
              ) : (
                <p className="mt-2 font-mono text-xs text-[#52524E]">
                  No SAN entries captured for this certificate.
                </p>
              )}
            </details>
          </div>

          {/* Certificate Chain Nodes — Expandable */}
          {ssl.chain.length > 0 && (
            <details className="dc-disclosure mt-5 border-2 border-[#111111]/25 bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <summary className="flex cursor-pointer items-center justify-between gap-2 font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                <span>Certificate Chain ({ssl.chain.length} node{ssl.chain.length === 1 ? '' : 's'})</span>
                <ChevronDown className="dc-chevron h-4 w-4 shrink-0" aria-hidden="true" />
              </summary>
              <div className="mt-3 space-y-2">
                {ssl.chain.map((cert, idx) => (
                  <div
                    key={`${cert.fingerprint256}-${idx}`}
                    className="border-2 border-[#111111] bg-[#111111] p-3.5 font-mono text-xs text-[#F7F6F2] dark:border-[#353530] dark:bg-[#141412]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-bold text-[#B7F52A]">
                        [{idx}] {idx === 0 ? 'Leaf Certificate' : `Chain Node ${idx}`}
                      </span>
                      <span className="text-[11px] tabular-nums text-[#E5E5E0]/75">
                        {cert.validFrom ? cert.validFrom.slice(0, 10) : '?'} &rarr;{' '}
                        {cert.validTo ? cert.validTo.slice(0, 10) : '?'}
                      </span>
                    </div>
                    <div className="mt-1.5 break-all font-semibold text-white">{cert.subject}</div>
                    <div className="mt-0.5 break-all text-[11px] text-[#E5E5E0]/80">
                      Issuer: {cert.issuer}
                    </div>
                    <div className="mt-1 break-all text-[10px] text-[#E5E5E0]/60">
                      SHA-256: {cert.fingerprint256}
                    </div>
                  </div>
                ))}
              </div>
            </details>
          )}

          {/* CAA & DNSSEC Hygiene Context */}
          <div className="mt-5 grid gap-3 border-t border-[#111111]/12 pt-5 md:grid-cols-2 dark:border-white/10">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold uppercase tracking-wider text-[#52524E]">
                  CAA Policy (RFC 8659)
                </span>
                <StatusPill status={result.security.caa.status} compact />
              </div>
              <div className="mt-2 space-y-1 text-[#2A2A28]">
                {result.security.caa.records.length > 0 ? (
                  <>
                    <div>
                      Authorized issue: {result.security.caa.issuingCas?.join(', ') || 'none'}
                    </div>
                    <div>
                      Wildcard (issuewild):{' '}
                      {result.security.caa.hasWildcardRestriction
                        ? result.security.caa.wildcardCas?.join(', ') || 'blocked (";")'
                        : 'Not set (wildcard renewal warning)'}
                    </div>
                    {result.security.caa.iodef && result.security.caa.iodef.length > 0 && (
                      <div className="break-all text-[11px] text-[#52524E]">
                        iodef: {result.security.caa.iodef.join(', ')}
                      </div>
                    )}
                  </>
                ) : (
                  <div className="text-[#52524E]">No CAA records published (optional).</div>
                )}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold uppercase tracking-wider text-[#52524E]">
                  {result.dns.dnssecPresence?.scopeLabel ?? 'DNSSEC Status'}
                </span>
                <StatusPill status={result.security.dnssec.status} compact />
              </div>
              <div className="mt-2 text-[#2A2A28]">
                {result.security.dnssec.notes?.[0] ??
                  (result.security.dnssec.hasDsRecord
                    ? 'DS/DNSKEY records present.'
                    : 'Unsigned (no DS record published; optional hardening).')}
              </div>
            </div>
          </div>

          <ScopedActionList items={scopedFixes} />
          {comparisonBanner}

          {/* Additional Notes & Honest Backend Limitations */}
          {ssl.notes.length > 1 && (
            <ul className="mt-4 space-y-1 border-t border-[#111111]/12 pt-4 font-mono text-xs text-[#2A2A28] dark:border-white/10">
              {ssl.notes.slice(1).map((note, idx) => (
                <li key={idx}>&bull; {note}</li>
              ))}
            </ul>
          )}

          <ScopeNoticeCallout>
            {ssl.limitations?.[0] ??
              'Inspects public-facing TLS on TCP port 443 via SNI only.'}{' '}
            Does not test OCSP stapling/CRL revocation, Certificate Transparency SCTs, custom ports,
            or active TLS 1.0/1.1 probes.
          </ScopeNoticeCallout>
        </div>

        <ExportFooter
          domain={result.domain}
          hint="SSL/TLS inspection results from live port 443 handshake."
          copiedMarkdown={copiedMarkdown}
          pdfPanelOpen={pdfPanelOpen}
          isScanning={isScanning}
          onRecheck={onRecheck}
          onTogglePdf={onTogglePdf}
          onDownloadCsv={onDownloadCsv}
          onCopySummary={onCopySummary}
        />
      </div>
    );
  }

  /* ========================================================================
     2. HTTP REDIRECT CHAIN SPECIALIZED REPORT
     ======================================================================== */
  if (focus === 'redirect') {
    const rd = result.redirect;
    const rc = rd.redirectConfig;
    const avail = rd.siteAvailability;

    const headline = rd.loopDetected
      ? 'Redirect loop detected'
      : rd.httpsDowngrade
        ? 'HTTPS downgrade redirect detected (HTTPS to HTTP)'
        : rd.maxHopsExceeded
          ? `Exceeded maximum redirect limit (>5 hops)`
          : rd.status === 'UNAVAILABLE'
            ? 'Could not trace HTTP redirect chain'
            : !rd.upgradesToHttps
              ? 'Plain HTTP did not upgrade to HTTPS'
              : rd.hopCount === 0
                ? `Direct response (HTTP ${rd.finalStatusCode ?? 'N/A'})`
                : `Upgrades to HTTPS in ${rd.hopCount} redirect${rd.hopCount === 1 ? '' : 's'} (final HTTP ${rd.finalStatusCode ?? 'N/A'})`;

    return (
      <div className={`brutal-card overflow-hidden ${borderAccent}`}>
        <div className="p-5 sm:p-6">
          {/* Header */}
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill status={rd.status} />
                <span className="inline-flex items-center gap-1.5 font-mono text-sm font-bold tracking-tight text-[#111111]">
                  <Route className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{result.domain}</span>
                </span>
                <span className="inline-flex h-6 items-center border border-[#111111]/30 bg-[#F7F6F2] px-2 font-mono text-[11px] font-semibold leading-none tabular-nums text-[#52524E] dark:border-[#353530] dark:bg-[#232320] dark:text-[#9B9A92]">
                  {rd.hopCount} REDIRECT{rd.hopCount === 1 ? '' : 'S'}
                </span>
                <span className="font-mono text-[11px] tabular-nums text-[#52524E]">
                  {(rd.durationMs / 1000).toFixed(2)}s
                </span>
              </div>

              <h2 className="mt-3 text-xl font-bold leading-snug tracking-tight text-[#111111] sm:text-2xl">
                {headline}
              </h2>
              <p className="mt-1.5 break-all font-mono text-xs text-[#2A2A28]">
                <span className="text-[#52524E]">START:</span> {rd.startUrl}{' '}
                <span className="mx-1 text-[#52524E]">&rarr;</span>{' '}
                <span className="text-[#52524E]">FINAL:</span> {rd.finalUrl ?? 'Unreachable'}
              </p>
            </div>

            <div className="flex shrink-0 flex-wrap items-center gap-2">
              <CopyFixBriefButton result={result} focus="redirect" />
              <button
                type="button"
                onClick={() => onOpenReport(result, 'redirect')}
                className="brutal-btn brutal-btn-secondary h-10 px-4 text-xs uppercase tracking-wide"
              >
                <span>Full Domain Report</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>
            </div>
          </div>

          {rd.error && (
            <div className="mt-4 flex items-start gap-2.5 border-2 border-[#111111] bg-[#FF4D4D]/10 p-3.5 font-mono text-xs text-[#991B1B] dark:border-[#F85149]/55 dark:text-[#FCA5A5]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{rd.error}</span>
            </div>
          )}

          {/* 4 Redirect KPI Tiles */}
          <div className="mt-5 grid gap-3 border-t border-[#111111]/12 pt-5 sm:grid-cols-2 lg:grid-cols-4 dark:border-white/10">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                Redirect Hops
              </div>
              <div className="mt-2 font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                {rd.hopCount}
              </div>
              <div className="mt-1.5 font-mono text-[11px] text-[#52524E]">
                {rc && rc.statusCodesUsed.length > 0
                  ? `Codes: ${rc.statusCodesUsed.join(' → ')}`
                  : 'No 3xx hops observed'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                HTTPS Upgrade
              </div>
              <div className="mt-2 flex items-center justify-between gap-2">
                <span className="font-display text-xl font-bold leading-none text-[#111111]">
                  {rd.httpsDowngrade
                    ? 'Downgrade'
                    : rd.upgradesToHttps
                      ? 'Upgrades'
                      : 'HTTP Only'}
                </span>
                {rc && <StatusPill status={rc.httpsEnforcement} compact />}
              </div>
              <div className="mt-1.5 font-mono text-[11px] text-[#52524E]">
                {rc ? formatWwwConsistency(rc.wwwConsistency) : 'Host unchanged'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                Final Destination
              </div>
              <div className="mt-2 flex items-center justify-between gap-2">
                <span className="font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                  {rd.finalStatusCode !== null ? `HTTP ${rd.finalStatusCode}` : 'N/A'}
                </span>
                {avail && <StatusPill status={avail.status} compact />}
              </div>
              <div className="mt-1.5 font-mono text-[11px] text-[#52524E]">
                {avail?.reachable ? 'Destination responded' : 'Destination not reached'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                Chain Flags
              </div>
              <div className="mt-2 space-y-1 font-mono text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#52524E]">Loop</span>
                  <span className="font-semibold text-[#111111]">
                    {rd.loopDetected ? 'Detected' : 'None'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#52524E]">Cross-domain</span>
                  <span className="font-semibold text-[#111111]">
                    {rd.crossDomainRedirect ? 'Yes' : 'No'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#52524E]">Max hops (&gt;5)</span>
                  <span className="font-semibold text-[#111111]">
                    {rd.maxHopsExceeded ? 'Exceeded' : 'Within limit'}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Hop-by-Hop Redirect Chain */}
          <div className="mt-5 border-t border-[#111111]/12 pt-5 dark:border-white/10">
            <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
              Hop-by-Hop Trace ({rd.hops.length} HTTP request{rd.hops.length === 1 ? '' : 's'})
            </div>
            {rd.hops.length > 0 ? (
              <div className="mt-3 space-y-2.5">
                {rd.hops.map((hop, idx) => (
                  <div
                    key={`${hop.url}-${idx}`}
                    className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-bold text-[#52524E]">HOP {idx + 1}</span>
                        <span
                          className={`border border-[#111111] px-2 py-0.5 font-bold ${
                            hop.statusCode >= 200 && hop.statusCode < 300
                              ? 'bg-[#B7F52A] text-[#111111] dark:border-[#0B0B0A] dark:bg-[#B7F52A] dark:text-[#111111]'
                              : hop.statusCode >= 300 && hop.statusCode < 400
                                ? 'bg-[#FFD026] text-[#111111] dark:border-[#0B0B0A] dark:bg-[#F5C423] dark:text-[#111111]'
                                : 'bg-[#FF4D4D] text-white dark:border-[#0B0B0A] dark:bg-[#F85149]'
                          }`}
                        >
                          HTTP {hop.statusCode}
                        </span>
                        {hop.redirectType && (
                          <span className="uppercase text-[10px] font-semibold text-[#52524E]">
                            {hop.redirectType}
                          </span>
                        )}
                      </div>
                      <span className="tabular-nums text-[#52524E]">{hop.durationMs}ms</span>
                    </div>
                    <div className="mt-2 break-all font-semibold text-[#111111]">{hop.url}</div>
                    {hop.location && (
                      <div className="mt-1 break-all text-[#2A2A28]">
                        <span className="text-[#52524E]">Location &rarr;</span> {hop.location}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <p className="mt-2 font-mono text-xs text-[#52524E]">
                No HTTP hops completed before timeout or connection failure.
              </p>
            )}
          </div>

          <ScopedActionList items={scopedFixes} />
          {comparisonBanner}

          {/* Notes & Honest Scope */}
          {rd.notes.length > 0 && (
            <ul className="mt-4 space-y-1 border-t border-[#111111]/12 pt-4 font-mono text-xs text-[#2A2A28] dark:border-white/10">
              {rd.notes.map((note, idx) => (
                <li key={idx}>&bull; {note}</li>
              ))}
            </ul>
          )}

          <ScopeNoticeCallout>
            Traces GET requests starting from <strong className="font-mono">{rd.startUrl}</strong>{' '}
            up to 5 redirects. JavaScript/meta-refresh redirects, WAF-gated browser flows, custom
            paths/query strings, and per-hop response headers beyond{' '}
            <code className="font-mono">Location</code> are not evaluated.
          </ScopeNoticeCallout>
        </div>

        <ExportFooter
          domain={result.domain}
          hint={`Live HTTP manual-redirect trace starting at ${rd.startUrl}.`}
          copiedMarkdown={copiedMarkdown}
          pdfPanelOpen={pdfPanelOpen}
          isScanning={isScanning}
          onRecheck={onRecheck}
          onTogglePdf={onTogglePdf}
          onDownloadCsv={onDownloadCsv}
          onCopySummary={onCopySummary}
        />
      </div>
    );
  }

  /* ========================================================================
     3. DNS & MX SPECIALIZED REPORT
     ======================================================================== */
  if (focus === 'dns') {
    const dns = result.dns;
    return (
      <div className={`brutal-card overflow-hidden ${borderAccent}`}>
        <div className="p-5 sm:p-6">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill status={dns.status} />
                <span className="inline-flex items-center gap-1.5 font-mono text-sm font-bold tracking-tight text-[#111111]">
                  <Server className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{result.domain}</span>
                </span>
                {dns.mailProvider && (
                  <span className="inline-flex h-6 items-center border border-[#111111]/30 bg-[#F7F6F2] px-2 font-mono text-[11px] font-semibold leading-none text-[#111111] dark:border-[#353530] dark:bg-[#232320]">
                    MAIL: {dns.mailProvider}
                  </span>
                )}
                <span className="font-mono text-[11px] tabular-nums text-[#52524E]">
                  {(dns.durationMs / 1000).toFixed(2)}s
                </span>
              </div>

              <h2 className="mt-3 text-xl font-bold leading-snug tracking-tight text-[#111111] sm:text-2xl">
                {dns.status === 'PASS'
                  ? `DNS & MX records verified (${dns.a.length} A, ${dns.mx.length} MX, ${dns.ns.length} NS)`
                  : dns.status === 'FAIL'
                    ? 'DNS resolution or MX host verification failed'
                    : dns.status === 'WARN'
                      ? 'DNS resolved with configuration warnings'
                      : 'DNS lookup unavailable'}
              </h2>
            </div>

            <div className="flex shrink-0 flex-wrap items-center gap-2">
              <CopyFixBriefButton result={result} focus="dns" />
              <button
                type="button"
                onClick={() => onOpenReport(result, 'dns')}
                className="brutal-btn brutal-btn-secondary h-10 shrink-0 px-4 text-xs uppercase tracking-wide"
              >
                <span>Full Domain Report</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>
            </div>
          </div>

          {dns.danglingCname?.detected && (
            <div className="mt-4 flex items-start gap-2.5 border-2 border-[#111111] bg-[#FF4D4D]/10 p-3.5 font-mono text-xs text-[#991B1B] dark:border-[#F85149]/55 dark:text-[#FCA5A5]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div>
                <div className="font-bold uppercase">
                  High-Severity Dangling CNAME Detected ({dns.danglingCname.cnameTarget})
                </div>
                <div className="mt-0.5">{dns.danglingCname.notes[0]}</div>
              </div>
            </div>
          )}

          <div className="mt-5 grid gap-3 border-t border-[#111111]/12 pt-5 sm:grid-cols-2 lg:grid-cols-4 dark:border-white/10">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                IPv4 (A)
              </div>
              <div className="mt-2 font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                {dns.a.length}
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-[#52524E]">
                {dns.a[0] ?? 'None'}
              </div>
            </div>
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                IPv6 (AAAA)
              </div>
              <div className="mt-2 font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                {dns.aaaa.length}
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-[#52524E]">
                {dns.aaaa[0] ?? 'Not configured'}
              </div>
            </div>
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                MX Readiness
              </div>
              <div className="mt-2 flex items-center justify-between gap-2">
                <span className="font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                  {dns.mxReadiness?.isNullMx ? 'Null MX' : dns.mx.length}
                </span>
                {dns.mxReadiness && <StatusPill status={dns.mxReadiness.status} compact />}
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-[#52524E]">
                {dns.mailProvider ?? (dns.mx.length > 0 ? 'Custom MX' : 'No MX records')}
              </div>
            </div>
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                Nameservers (NS)
              </div>
              <div className="mt-2 flex items-center justify-between gap-2">
                <span className="font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                  {dns.ns.length}
                </span>
                {dns.nsRedundancyStatus && <StatusPill status={dns.nsRedundancyStatus} compact />}
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-[#52524E]">
                {dns.ns[0] ?? 'None'}
              </div>
            </div>
          </div>

          <div className="mt-5 grid gap-3 border-t border-[#111111]/12 pt-5 md:grid-cols-2 dark:border-white/10">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                A &amp; AAAA Records
              </div>
              <div className="mt-2 space-y-1">
                {dns.a.map((ip) => (
                  <div key={ip}>A: {ip}</div>
                ))}
                {dns.aaaa.map((ip) => (
                  <div key={ip} className="break-all">
                    AAAA: {ip}
                  </div>
                ))}
                {dns.cname &&
                  dns.cname.map((c) => (
                    <div key={c} className="break-all">
                      CNAME: {c}
                    </div>
                  ))}
                {dns.a.length === 0 && dns.aaaa.length === 0 && !dns.cname?.length && (
                  <span className="text-[#52524E]">No A, AAAA, or CNAME records returned.</span>
                )}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                Mail Exchangers (MX: {dns.mx.length})
              </div>
              <div className="mt-2 space-y-1">
                {dns.mx.length > 0 ? (
                  dns.mx.map((m) => (
                    <div key={`${m.priority}-${m.exchange}`} className="break-all">
                      [{m.priority}] {m.exchange || '(Null MX)'}
                      {m.resolvedIps && m.resolvedIps.length > 0 ? ` -> ${m.resolvedIps[0]}` : ''}
                      {m.resolvable === false && m.exchange ? ' [UNRESOLVABLE]' : ''}
                    </div>
                  ))
                ) : (
                  <span className="text-[#52524E]">No MX records published.</span>
                )}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                Nameservers (NS: {dns.ns.length})
              </div>
              <div className="mt-2 space-y-1 break-all">
                {dns.ns.length > 0 ? (
                  dns.ns.map((ns) => <div key={ns}>{ns}</div>)
                ) : (
                  <span className="text-[#52524E]">None returned</span>
                )}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                SOA Record
              </div>
              {dns.soa ? (
                <div className="mt-2 space-y-1 break-all">
                  <div>Primary NS: {dns.soa.nsname}</div>
                  <div>Hostmaster: {dns.soa.hostmaster}</div>
                  <div className="tabular-nums text-[#52524E]">
                    Serial {dns.soa.serial} · Refresh {dns.soa.refresh}s · Min TTL {dns.soa.minttl}s
                  </div>
                </div>
              ) : (
                <div className="mt-2 text-[#52524E]">No SOA record returned.</div>
              )}
            </div>
          </div>

          {dns.txt.length > 0 && (
            <details className="dc-disclosure mt-4 border-2 border-[#111111]/25 bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <summary className="flex cursor-pointer items-center justify-between gap-2 font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                <span>Raw TXT Records ({dns.txt.length})</span>
                <ChevronDown className="dc-chevron h-4 w-4 shrink-0" aria-hidden="true" />
              </summary>
              <div className="mt-3 space-y-1.5 font-mono text-[11px]">
                {dns.txt.map((t, idx) => (
                  <div
                    key={idx}
                    className="break-all border border-[#111111]/15 bg-white p-2 dark:border-[#353530] dark:bg-[#1A1A18]"
                  >
                    {t}
                  </div>
                ))}
              </div>
            </details>
          )}

          {/* DNS Hygiene: CAA & DNSSEC Presence */}
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold uppercase tracking-wider text-[#52524E]">
                  CAA Records ({(dns.caa ?? result.security.caa).records.length})
                </span>
                <StatusPill status={(dns.caa ?? result.security.caa).status} compact />
              </div>
              <div className="mt-2 space-y-1 text-[#2A2A28]">
                {(dns.caa ?? result.security.caa).records.length > 0 ? (
                  <>
                    {(dns.caa ?? result.security.caa).records.map((rec, i) => (
                      <div key={i} className="break-all">
                        {rec}
                      </div>
                    ))}
                    {(dns.caa ?? result.security.caa).missingIssuewildWarning && (
                      <div className="font-semibold text-[#7A5600] dark:text-[#FCD34D]">
                        Warning: issue is set without issuewild (wildcard renewal risk).
                      </div>
                    )}
                  </>
                ) : (
                  <span className="text-[#52524E]">No CAA records published (optional).</span>
                )}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold uppercase tracking-wider text-[#52524E]">
                  {dns.dnssecPresence?.scopeLabel ?? 'DNSSEC Record Presence (DS/DNSKEY)'}
                </span>
                <StatusPill status={result.security.dnssec.status} compact />
              </div>
              <div className="mt-2 space-y-1 text-[#2A2A28]">
                <div>
                  DS: {result.security.dnssec.hasDsRecord ? 'Present' : 'None'} &middot; DNSKEY:{' '}
                  {result.security.dnssec.hasDnskeyRecord ? 'Present' : 'None'}
                  {result.security.dnssec.adFlag !== null && result.security.dnssec.adFlag !== undefined
                    ? ` · AD=${result.security.dnssec.adFlag ? '1' : '0'}`
                    : ''}
                </div>
                {result.security.dnssec.notes?.[0] && (
                  <div className="text-[11px] text-[#52524E]">{result.security.dnssec.notes[0]}</div>
                )}
              </div>
            </div>
          </div>

          <ScopedActionList items={scopedFixes} />
          {comparisonBanner}

          {dns.notes.length > 0 && (
            <ul className="mt-4 space-y-1 font-mono text-xs text-[#2A2A28]">
              {dns.notes.map((n, i) => (
                <li key={i}>&bull; {n}</li>
              ))}
            </ul>
          )}

          {dns.limitations && dns.limitations.length > 0 && (
            <ScopeNoticeCallout>{dns.limitations[0]}</ScopeNoticeCallout>
          )}
        </div>

        <ExportFooter
          domain={result.domain}
          hint="Live public recursive DNS resolution (A, AAAA, CNAME, MX, NS, SOA, TXT)."
          copiedMarkdown={copiedMarkdown}
          pdfPanelOpen={pdfPanelOpen}
          isScanning={isScanning}
          onRecheck={onRecheck}
          onTogglePdf={onTogglePdf}
          onDownloadCsv={onDownloadCsv}
          onCopySummary={onCopySummary}
        />
      </div>
    );
  }

  /* ========================================================================
     4. EMAIL AUTH (SPF / DMARC / DKIM / MTA-STS / TLS-RPT) SPECIALIZED REPORT
     ======================================================================== */
  if (focus === 'email') {
    const email = result.emailAuth;
    const mailRep = result.security.mailReputation ?? result.security.dnsbl;

    return (
      <div className={`brutal-card overflow-hidden ${borderAccent}`}>
        <div className="p-5 sm:p-6">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill status={email.status} />
                <span className="inline-flex items-center gap-1.5 font-mono text-sm font-bold tracking-tight text-[#111111]">
                  <Mail className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{result.domain}</span>
                </span>
                {result.dns.mailProvider && (
                  <span className="inline-flex h-6 items-center border border-[#111111]/30 bg-[#F7F6F2] px-2 font-mono text-[11px] font-semibold leading-none text-[#111111] dark:border-[#353530] dark:bg-[#232320]">
                    {result.dns.mailProvider}
                  </span>
                )}
                <span className="font-mono text-[11px] tabular-nums text-[#52524E]">
                  {(email.durationMs / 1000).toFixed(2)}s
                </span>
              </div>

              <h2 className="mt-3 text-xl font-bold leading-snug tracking-tight text-[#111111] sm:text-2xl">
                SPF ({email.spf.lookupCount}/{email.spf.maxLookups}) &middot; DMARC (p=
                {email.dmarc.policy})
              </h2>
            </div>

            <div className="flex shrink-0 flex-wrap items-center gap-2">
              <CopyFixBriefButton result={result} focus="email" />
              <button
                type="button"
                onClick={() => onOpenReport(result, 'email')}
                className="brutal-btn brutal-btn-secondary h-10 shrink-0 px-4 text-xs uppercase tracking-wide"
              >
                <span>Full Domain Report</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>
            </div>
          </div>

          {(email.dmarc.monitoringWithoutRua ||
            (email.dmarc.policy === 'none' && email.dmarc.rua.length === 0)) && (
            <div className="mt-4 flex items-start gap-2.5 border-2 border-[#111111] bg-[#FFD026]/20 p-3.5 font-mono text-xs text-[#6B4E00] dark:border-[#F5C423]/50 dark:text-[#FCD34D]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div>
                <div className="font-bold uppercase">
                  DMARC p=none Without rua= Report Address
                </div>
                <div className="mt-0.5">
                  Monitoring-only DMARC with no rua= gives zero spoofing protection and zero
                  visibility into failing senders.
                </div>
              </div>
            </div>
          )}

          <div className="mt-5 grid gap-3 border-t border-[#111111]/12 pt-5 sm:grid-cols-2 lg:grid-cols-4 dark:border-white/10">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                  SPF Lookups
                </span>
                <StatusPill status={email.spf.status} compact />
              </div>
              <div className="mt-2 font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                {email.spf.lookupCount}/{email.spf.maxLookups}
              </div>
              <div className="mt-1.5 font-mono text-[11px] text-[#52524E]">
                {email.spf.loopDetected
                  ? 'Circular loop detected'
                  : `Qualifier: ${email.spf.allQualifier}`}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                  DMARC Policy
                </span>
                <StatusPill status={email.dmarc.status} compact />
              </div>
              <div className="mt-2 font-display text-2xl font-bold leading-none text-[#111111]">
                p={email.dmarc.policy}
              </div>
              <div className="mt-1.5 font-mono text-[11px] text-[#52524E]">
                {email.dmarc.pct !== null ? `pct=${email.dmarc.pct}% · ` : ''}
                {email.dmarc.rua.length} rua URI{email.dmarc.rua.length === 1 ? '' : 's'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                  DKIM Key
                </span>
                <StatusPill status={email.dkim.status} compact />
              </div>
              <div className="mt-2 font-display text-xl font-bold leading-none text-[#111111]">
                {email.dkim.keyBits
                  ? `${email.dkim.keyBits}-bit ${email.dkim.keyType ?? ''}`.trim()
                  : email.dkim.tested
                    ? email.dkim.status
                    : 'Not Tested'}
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-[#52524E]">
                {email.dkim.selector ? `Selector: ${email.dkim.selector}` : 'Provide selector above'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#52524E]">
                  Mail-IP DNSBL
                </span>
                <StatusPill status={mailRep?.status ?? 'UNAVAILABLE'} compact />
              </div>
              <div className="mt-2 font-display text-2xl font-bold leading-none tabular-nums text-[#111111]">
                {mailRep ? `${mailRep.hits.length} hit${mailRep.hits.length === 1 ? '' : 's'}` : 'N/A'}
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-[#52524E]">
                {mailRep ? `${mailRep.checkedIps.length} MX IP(s) checked` : 'Not evaluated'}
              </div>
            </div>
          </div>

          {/* SPF Record & Recursive Chain */}
          <div className="mt-5 space-y-3 border-t border-[#111111]/12 pt-5 dark:border-white/10">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-4 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                SPF Record &amp; Recursive Lookup Chain
              </div>
              <pre className="mt-2 overflow-x-auto border border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#B7F52A] dark:border-[#353530] dark:bg-[#141412]">
                {email.spf.record ?? 'No v=spf1 TXT record published'}
              </pre>
              {email.spf.chain.length > 0 && (
                <div className="mt-3 space-y-1.5 font-mono text-[11px]">
                  {email.spf.chain.map((hop, idx) => (
                    <div
                      key={`${hop.domain}-${idx}`}
                      style={{ marginLeft: `${Math.min(hop.depth, 4) * 12}px` }}
                      className="border-l-2 border-[#111111] bg-white p-2 dark:border-[#4A4A43] dark:bg-[#1A1A18]"
                    >
                      <div className="font-semibold text-[#111111]">
                        [Depth {hop.depth}] {hop.domain}
                        {hop.voidLookup ? ' (void lookup)' : ''}
                      </div>
                      <div className="mt-0.5 break-all text-[#52524E]">
                        {hop.record ?? hop.error ?? 'No SPF record'}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-4 dark:border-[#353530] dark:bg-[#232320]">
              <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
                DMARC Record ({email.dmarc.discoveredAt ?? `_dmarc.${result.domain}`})
              </div>
              <pre className="mt-2 overflow-x-auto border border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#F7F6F2] dark:border-[#353530] dark:bg-[#141412]">
                {email.dmarc.record ?? 'No v=DMARC1 TXT record published'}
              </pre>
              {email.dmarc.notes.length > 0 && (
                <p className="mt-2 font-mono text-xs text-[#2A2A28]">{email.dmarc.notes[0]}</p>
              )}
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              {email.mtaSts && (
                <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold uppercase text-[#52524E]">MTA-STS</span>
                    <StatusPill status={email.mtaSts.status} compact />
                  </div>
                  <div className="mt-1.5 break-all text-[#2A2A28]">
                    {email.mtaSts.policyPresent
                      ? `mode=${email.mtaSts.mode}, max_age=${email.mtaSts.maxAge}s`
                      : email.mtaSts.record ?? 'Not configured (optional)'}
                  </div>
                </div>
              )}
              {email.tlsRpt && (
                <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold uppercase text-[#52524E]">SMTP TLS-RPT</span>
                    <StatusPill status={email.tlsRpt.status} compact />
                  </div>
                  <div className="mt-1.5 break-all text-[#2A2A28]">
                    {email.tlsRpt.record ?? 'Not configured (optional)'}
                  </div>
                </div>
              )}
              {email.bimi && (
                <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold uppercase text-[#52524E]">BIMI</span>
                    <StatusPill status={email.bimi.status} compact />
                  </div>
                  <div className="mt-1.5 space-y-1 break-all text-[#2A2A28]">
                    {email.bimi.present ? (
                      <>
                        <div>Logo: {email.bimi.logoUrl ?? 'none'}</div>
                        <div>VMC: {email.bimi.authorityUrl ?? 'none'}</div>
                      </>
                    ) : (
                      <div>Not published at default._bimi</div>
                    )}
                    <div className="text-[11px] text-[#52524E]">
                      DMARC prerequisite: {email.bimi.dmarcEligible ? 'Met' : 'Not met (needs p=quarantine/reject)'}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          <ScopedActionList items={scopedFixes} />
          {comparisonBanner}

          <ScopeNoticeCallout>
            Verifies published DNS records (SPF, DMARC, optional DKIM selector, BIMI TXT, MTA-STS,
            TLS-RPT) and MX-IP DNSBLs. Does not send live test emails or fetch external BIMI
            SVG/VMC files.
          </ScopeNoticeCallout>
        </div>

        <ExportFooter
          domain={result.domain}
          hint="Live SPF (RFC 7208), DMARC (RFC 7489), optional DKIM bit-length, BIMI, MTA-STS, TLS-RPT, and MX-IP DNSBL check."
          copiedMarkdown={copiedMarkdown}
          pdfPanelOpen={pdfPanelOpen}
          isScanning={isScanning}
          onRecheck={onRecheck}
          onTogglePdf={onTogglePdf}
          onDownloadCsv={onDownloadCsv}
          onCopySummary={onCopySummary}
        />
      </div>
    );
  }

  /* ========================================================================
     5. REVERSE DNS (IPv4 + IPv6 PTR & FCrDNS) SPECIALIZED REPORT
     ======================================================================== */
  const ptrList = result.dns.ptr;
  const resolvedPtrCount = ptrList.filter((p) => p.hostnames.length > 0).length;
  const fcrdnsFailCount = ptrList.filter((p) => p.fcrdnsValid === false).length;

  return (
    <div className={`brutal-card overflow-hidden ${borderAccent}`}>
      <div className="p-5 sm:p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill status={moduleStatus} />
              <span className="inline-flex items-center gap-1.5 font-mono text-sm font-bold tracking-tight text-[#111111]">
                <Network className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{result.domain}</span>
              </span>
              <span className="inline-flex h-6 items-center border border-[#111111]/30 bg-[#F7F6F2] px-2 font-mono text-[11px] font-semibold leading-none tabular-nums text-[#52524E] dark:border-[#353530] dark:bg-[#232320] dark:text-[#9B9A92]">
                {resolvedPtrCount}/{ptrList.length} PTRs RESOLVED
              </span>
              {fcrdnsFailCount > 0 && (
                <span className="brutal-badge-compact status-WARN">
                  {fcrdnsFailCount} FCrDNS MISMATCH
                </span>
              )}
            </div>

            <h2 className="mt-3 text-xl font-bold leading-snug tracking-tight text-[#111111] sm:text-2xl">
              {ptrList.length === 0
                ? 'No IPv4 (A) or IPv6 (AAAA) records found for reverse DNS lookup'
                : fcrdnsFailCount > 0
                  ? `FCrDNS mismatch on ${fcrdnsFailCount} IP${fcrdnsFailCount === 1 ? '' : 's'} (outbound mail rejection risk)`
                  : resolvedPtrCount === ptrList.length
                    ? `Reverse DNS (PTR) & FCrDNS verified for all ${ptrList.length} IP${ptrList.length === 1 ? '' : 's'}`
                    : resolvedPtrCount > 0
                      ? `PTR resolved for ${resolvedPtrCount} of ${ptrList.length} server IP addresses`
                      : 'No PTR records published for resolved server IPs'}
            </h2>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <CopyFixBriefButton result={result} focus="rdns" />
            <button
              type="button"
              onClick={() => onOpenReport(result, 'dns')}
              className="brutal-btn brutal-btn-secondary h-10 shrink-0 px-4 text-xs uppercase tracking-wide"
            >
              <span>Full DNS &amp; Report</span>
              <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="mt-5 space-y-2.5 border-t border-[#111111]/12 pt-5 dark:border-white/10">
          <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E]">
            IPv4 &amp; IPv6 Reverse DNS (PTR) + FCrDNS ({ptrList.length})
          </div>
          {ptrList.length > 0 ? (
            <div className="space-y-2">
              {ptrList.map((entry) => (
                <div
                  key={entry.ip}
                  className="flex flex-col gap-2 border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#353530] dark:bg-[#232320]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusPill status={entry.status} compact />
                      <span className="border border-[#111111]/25 bg-white px-1.5 py-0.5 text-[10px] font-bold text-[#52524E] dark:border-[#353530] dark:bg-[#1A1A18]">
                        {entry.ipFamily ?? (entry.ip.includes(':') ? 'IPv6' : 'IPv4')}
                      </span>
                      <span className="break-all font-bold tabular-nums text-[#111111]">
                        {entry.ip}
                      </span>
                    </div>
                    {entry.fcrdnsValid === true ? (
                      <span className="brutal-badge-compact status-PASS">FCrDNS PASS</span>
                    ) : entry.fcrdnsValid === false ? (
                      <span className="brutal-badge-compact status-FAIL">FCrDNS FAIL</span>
                    ) : (
                      <span className="brutal-badge-compact status-UNAVAILABLE">FCrDNS N/A</span>
                    )}
                  </div>
                  <div className="break-all text-[#2A2A28]">
                    <span className="text-[#52524E]">PTR:</span>{' '}
                    {entry.hostnames.length > 0
                      ? entry.hostnames.join(', ')
                      : (entry.error ?? 'No PTR record')}
                  </div>
                  {entry.fcrdnsValid === false && (
                    <div className="text-[11px] font-semibold text-[#B91C1C] dark:text-[#FCA5A5]">
                      Forward lookup for PTR hostname did not return {entry.ip} (resolved:{' '}
                      {entry.fcrdnsResolvedIps?.join(', ') || 'none'}).
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="font-mono text-xs text-[#52524E]">
              This hostname did not return any IPv4 (A) or IPv6 (AAAA) records for reverse lookup.
              Try scanning a specific mail server hostname (such as mail.example.com).
            </p>
          )}
        </div>

        <ScopedActionList items={scopedFixes} />

        <ScopeNoticeCallout title="Scope Note">
          Reverse DNS &amp; FCrDNS are queried on up to 4 IPv4 (A) and 4 IPv6 (AAAA) addresses per
          hostname. Missing or CDN-branded PTRs on web servers (Cloudflare, Shopify, Vercel) are
          normal; PTR + FCrDNS primarily affect dedicated outbound mail servers.
        </ScopeNoticeCallout>
      </div>

      <ExportFooter
        domain={result.domain}
        hint="Live IPv4 & IPv6 PTR reverse DNS and FCrDNS verification."
        copiedMarkdown={copiedMarkdown}
        pdfPanelOpen={pdfPanelOpen}
        isScanning={isScanning}
        onRecheck={onRecheck}
        onTogglePdf={onTogglePdf}
        onDownloadCsv={onDownloadCsv}
        onCopySummary={onCopySummary}
      />
    </div>
  );
});
