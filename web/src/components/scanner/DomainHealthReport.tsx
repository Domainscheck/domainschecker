import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  Building2,
  CalendarClock,
  Check,
  CheckCircle2,
  ChevronDown,
  ClipboardCopy,
  Code2,
  Download,
  FileText,
  Globe,
  HelpCircle,
  Loader2,
  Mail,
  Network,
  RefreshCw,
  Share2,
} from 'lucide-react';
import type { KnownBrandInfo } from '../../data/knownBrands';
import type { CheckStatus, DomainDiagnosticResult } from '../../types/diagnostics';
import { FixRecordBlock, ScopeNoticeCallout } from './FixRecordBlock';
import {
  buildDomainActionPlan,
  buildFixGuideText,
  buildIssueDeveloperNote,
  buildReportHealthGroups,
  compareScanResults,
  type ActionItem,
  type ReportCheckRow,
  type ReportGroupKey,
  type TechnicalTab,
} from './remediation';
import { StatusPill } from './StatusPill';
import { TechnicalInspector } from './TechnicalInspector';

export interface DomainHealthReportProps {
  result: DomainDiagnosticResult;
  previousResult?: DomainDiagnosticResult | null;
  isScanning?: boolean;
  onRecheck: (domain: string) => void;
  onDownloadCsv: () => void;
  onTogglePdf: () => void;
  pdfPanelOpen?: boolean;
  initialTechTab?: TechnicalTab;
  defaultTechOpen?: boolean;
  inModal?: boolean;
  brandContext?: KnownBrandInfo | null;
}

function formatScanTime(iso: string): string {
  try {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return 'Just now';
    return dt.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
    });
  } catch {
    return 'Just now';
  }
}

function GroupIcon({ group }: { group: ReportGroupKey }) {
  const cls = 'h-4 w-4 shrink-0 text-[#111111] dark:text-[#D6D5CE]';
  switch (group) {
    case 'website':
      return <Globe className={cls} aria-hidden="true" />;
    case 'email':
      return <Mail className={cls} aria-hidden="true" />;
    case 'dns':
      return <Network className={cls} aria-hidden="true" />;
    case 'registration':
    default:
      return <CalendarClock className={cls} aria-hidden="true" />;
  }
}

function formatGroupSummary(
  critical: number,
  warning: number,
  incomplete: number,
  passed: number
): string {
  const parts: string[] = [];
  if (critical > 0) parts.push(`${critical} critical`);
  if (warning > 0) parts.push(`${warning} warning${warning === 1 ? '' : 's'}`);
  if (incomplete > 0) parts.push(`${incomplete} incomplete`);
  if (parts.length === 0 && passed > 0) return `All ${passed} checked passed`;
  if (passed > 0) parts.push(`${passed} passed`);
  return parts.join(' · ') || 'No issues';
}

const ActionIssueCard = memo(function ActionIssueCard({
  domain,
  item,
  isScanning,
  copiedId,
  onCopyDevNote,
  onJumpToTech,
  onRecheck,
}: {
  domain: string;
  item: ActionItem;
  isScanning: boolean;
  copiedId: string | null;
  onCopyDevNote: (item: ActionItem) => void;
  onJumpToTech: (tab: TechnicalTab) => void;
  onRecheck: (domain: string) => void;
}) {
  const isCritical = item.severity === 'FAIL';
  const isCopied = copiedId === item.id;

  return (
    <article
      id={`issue-${item.id}`}
      className={`scroll-mt-24 border-2 border-[#111111] bg-white p-4 sm:p-5 ${
        isCritical
          ? 'border-l-[6px] border-l-[#C81E1E] shadow-[4px_4px_0px_#111111] dark:border-[#4A4A43] dark:border-l-[#DC2626] dark:bg-[#1A1A18]'
          : 'border-l-[6px] border-l-[#D49B00] shadow-[3px_3px_0px_#111111] dark:border-[#353530] dark:border-l-[#F5C423] dark:bg-[#1A1A18]'
      }`}
    >
      {/* Header: Severity pill + Category */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill
            status={item.severity}
            label={isCritical ? 'Critical' : 'Warning'}
            compact
          />
          <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52524E]">
            {item.category}
          </span>
        </div>
        <button
          type="button"
          onClick={() => onCopyDevNote(item)}
          className="inline-flex min-h-[32px] cursor-pointer items-center gap-1.5 border border-[#111111]/35 bg-[#F7F6F2] px-2.5 font-mono text-[11px] font-semibold text-[#111111] transition-colors hover:bg-[#B7F52A] dark:border-[#4A4A43] dark:bg-[#232320] dark:text-[#F5F4EF] dark:hover:border-[#B7F52A]"
        >
          {isCopied ? (
            <>
              <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <ClipboardCopy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Copy for developer</span>
            </>
          )}
        </button>
      </div>

      {/* Plain-language title */}
      <h3 className="mt-3 font-display text-lg font-bold leading-snug text-[#111111] sm:text-xl">
        {item.title}
      </h3>

      {/* 4-part structured explanation */}
      <dl className="mt-3 space-y-2 text-sm leading-relaxed text-[#2A2A28]">
        <div>
          <dt className="inline font-semibold text-[#111111]">What happened: </dt>
          <dd className="inline">{item.description}</dd>
        </div>
        <div>
          <dt className="inline font-semibold text-[#111111]">Why it matters: </dt>
          <dd className="inline">{item.impact}</dd>
        </div>
      </dl>

      {/* Recommended fix */}
      <div className="mt-3.5 border-2 border-[#111111] bg-[#F7F6F2] p-3.5 dark:border-[#353530] dark:bg-[#232320]">
        <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#111111]">
          What to do
        </div>
        <p className="mt-1 text-sm leading-relaxed text-[#111111]">{item.fix}</p>

        {item.fixRecord && <FixRecordBlock fixRecord={item.fixRecord} />}

        {item.manualSteps && item.manualSteps.length > 0 && (
          <ol className="mt-2.5 list-decimal space-y-1 pl-5 text-xs leading-relaxed text-[#2A2A28] sm:text-[13px]">
            {item.manualSteps.map((step, idx) => (
              <li key={idx}>{step}</li>
            ))}
          </ol>
        )}

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#111111]/12 pt-2.5 text-xs text-[#2A2A28] dark:border-white/10">
          <span>
            <strong className="font-semibold text-[#111111]">How to verify:</strong>{' '}
            {item.verifyStep}
          </span>
          <button
            type="button"
            disabled={isScanning}
            onClick={() => onRecheck(domain)}
            className="inline-flex shrink-0 cursor-pointer items-center gap-1 font-mono text-[11px] font-bold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A] disabled:opacity-50"
          >
            <RefreshCw className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>Run check again</span>
          </button>
        </div>
      </div>

      {/* Expandable technical evidence */}
      <details className="dc-disclosure mt-3 border border-[#111111]/20 bg-white dark:border-[#353530] dark:bg-[#141412]">
        <summary className="flex min-h-[38px] cursor-pointer items-center justify-between gap-2 px-3 py-2 font-mono text-xs font-semibold text-[#2A2A28] hover:bg-[#F7F6F2] dark:hover:bg-[#232320]">
          <span>Technical evidence</span>
          <ChevronDown className="dc-chevron h-4 w-4 shrink-0" aria-hidden="true" />
        </summary>
        <div className="space-y-2 border-t border-[#111111]/15 px-3 py-2.5 font-mono text-xs text-[#2A2A28] dark:border-white/10">
          <div>
            <span className="font-semibold text-[#111111]">Technical check:</span>{' '}
            {item.technicalName}
          </div>
          {item.technicalDetails.length > 0 && (
            <ul className="space-y-1 text-[11px] text-[#52524E]">
              {item.technicalDetails.map((detail, idx) => (
                <li key={idx} className="break-all">
                  &bull; {detail}
                </li>
              ))}
            </ul>
          )}
          <button
            type="button"
            onClick={() => onJumpToTech(item.tab)}
            className="inline-flex cursor-pointer items-center gap-1 font-mono text-[11px] font-bold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A]"
          >
            <span>Open raw {item.tab.toUpperCase()} records</span>
            <ArrowDown className="h-3 w-3 shrink-0" aria-hidden="true" />
          </button>
        </div>
      </details>
    </article>
  );
});

const CompactCheckRow = memo(function CompactCheckRow({
  check,
  showGroupTag = false,
  onJumpToTech,
}: {
  check: ReportCheckRow;
  showGroupTag?: boolean;
  onJumpToTech: (tab: TechnicalTab) => void;
}) {
  const isIssue = check.status === 'FAIL' || check.status === 'WARN';
  const rowTone =
    check.status === 'FAIL'
      ? 'border-l-4 border-l-[#C81E1E] bg-[#C81E1E]/[0.05] dark:border-l-[#DC2626] dark:bg-[#DC2626]/10'
      : check.status === 'WARN'
        ? 'border-l-4 border-l-[#D49B00] bg-[#FFD026]/15 dark:border-l-[#F5C423] dark:bg-[#F5C423]/10'
        : check.status === 'UNAVAILABLE' || check.status === 'NOT_TESTED'
          ? 'border-l-4 border-l-[#73736D] bg-[#F7F6F2] dark:border-l-[#6B6A62] dark:bg-[#232320]'
          : 'border-l-4 border-l-transparent bg-white dark:bg-[#1A1A18]';

  return (
    <details className={`dc-disclosure border-b border-[#111111]/12 last:border-b-0 dark:border-white/10 ${rowTone}`}>
      <summary
        className={`flex cursor-pointer items-center justify-between gap-3 px-3.5 transition-colors hover:bg-[#F7F6F2]/70 sm:px-4 dark:hover:bg-[#232320] ${
          isIssue ? 'py-3.5' : 'py-2.5'
        }`}
      >
        <div className="flex min-w-0 flex-1 flex-col gap-1 sm:flex-row sm:items-center sm:gap-3">
          <div className="shrink-0">
            <StatusPill status={check.status} compact />
          </div>
          <div className="min-w-0 flex-1">
            <div
              className={`leading-snug ${
                isIssue
                  ? 'text-sm font-bold text-[#111111]'
                  : 'text-sm font-medium text-[#2A2A28]'
              }`}
            >
              {check.plainTitle}
            </div>
            {(isIssue || check.status === 'UNAVAILABLE' || check.status === 'NOT_TESTED') && (
              <div className="mt-0.5 text-xs text-[#52524E]">{check.summary}</div>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          {showGroupTag && (
            <span className="hidden font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E] sm:inline">
              {check.groupLabel}
            </span>
          )}
          {check.keyValue && (
            <span className="hidden max-w-[160px] truncate font-mono text-[11px] text-[#52524E] md:inline">
              {check.keyValue}
            </span>
          )}
          <ChevronDown
            className="dc-chevron h-4 w-4 shrink-0 text-[#52524E]"
            aria-hidden="true"
          />
        </div>
      </summary>

      <div className="space-y-2 border-t border-[#111111]/10 bg-[#F7F6F2]/60 px-4 py-3 text-xs text-[#2A2A28] sm:px-5 dark:border-white/10 dark:bg-[#141412]">
        <div className="sm:hidden">
          <span className="font-semibold text-[#111111]">Summary:</span> {check.summary}
        </div>
        <div>
          <span className="font-semibold text-[#111111]">Technical check:</span>{' '}
          <span className="font-mono">{check.technicalName}</span>
        </div>
        {check.evidence.length > 0 && (
          <ul className="space-y-1 font-mono text-[11px] text-[#52524E]">
            {check.evidence.slice(0, 6).map((line, idx) => (
              <li key={idx} className="break-all">
                &bull; {line}
              </li>
            ))}
          </ul>
        )}
        <div className="flex flex-wrap items-center gap-4 pt-1">
          {check.actionItemId && (
            <a
              href={`#issue-${check.actionItemId}`}
              className="font-mono text-[11px] font-bold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A]"
            >
              Go to fix instructions &uarr;
            </a>
          )}
          <button
            type="button"
            onClick={() => onJumpToTech(check.tab)}
            className="cursor-pointer font-mono text-[11px] font-semibold text-[#111111] underline decoration-1 underline-offset-4 hover:bg-[#B7F52A]"
          >
            View raw records
          </button>
        </div>
      </div>
    </details>
  );
});

export const DomainHealthReport = memo(function DomainHealthReport({
  result,
  previousResult = null,
  isScanning = false,
  onRecheck,
  onDownloadCsv,
  onTogglePdf,
  pdfPanelOpen = false,
  initialTechTab = 'dns',
  defaultTechOpen = false,
  inModal = false,
  brandContext = null,
}: DomainHealthReportProps) {
  const [techOpen, setTechOpen] = useState(defaultTechOpen);
  const [techTab, setTechTab] = useState<TechnicalTab>(initialTechTab);
  const [checksFilter, setChecksFilter] = useState<'all' | 'attention' | 'passed'>('all');
  const [copiedFindings, setCopiedFindings] = useState(false);
  const [copiedShareLink, setCopiedShareLink] = useState(false);
  const [copiedIssueId, setCopiedIssueId] = useState<string | null>(null);

  const techSectionRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    setTechTab(initialTechTab);
  }, [initialTechTab, result.domain]);

  useEffect(() => {
    if (defaultTechOpen) {
      setTechOpen(true);
    }
  }, [defaultTechOpen, result.domain]);

  const plan = useMemo(() => buildDomainActionPlan(result), [result]);
  const { groups, allChecksSorted } = useMemo(
    () => buildReportHealthGroups(result, plan),
    [result, plan]
  );
  const comparison = useMemo(
    () => (previousResult && previousResult.domain === result.domain ? compareScanResults(previousResult, result) : null),
    [previousResult, result]
  );

  const actionableIssues = useMemo(
    () => [...plan.criticalItems, ...plan.warningItems],
    [plan.criticalItems, plan.warningItems]
  );

  const filteredAllChecks = useMemo(() => {
    if (checksFilter === 'attention') {
      return allChecksSorted.filter(
        (c) => c.status === 'FAIL' || c.status === 'WARN' || c.status === 'UNAVAILABLE' || c.status === 'NOT_TESTED'
      );
    }
    if (checksFilter === 'passed') {
      return allChecksSorted.filter((c) => c.status === 'PASS');
    }
    return allChecksSorted;
  }, [allChecksSorted, checksFilter]);

  const attentionCount = useMemo(
    () =>
      allChecksSorted.filter(
        (c) => c.status === 'FAIL' || c.status === 'WARN' || c.status === 'UNAVAILABLE' || c.status === 'NOT_TESTED'
      ).length,
    [allChecksSorted]
  );

  const passedCheckCount = useMemo(
    () => allChecksSorted.filter((c) => c.status === 'PASS').length,
    [allChecksSorted]
  );

  const handleJumpToTech = useCallback((tab: TechnicalTab) => {
    setTechTab(tab);
    setTechOpen(true);
    requestAnimationFrame(() => {
      techSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  }, []);

  const handleCopyFindings = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(buildFixGuideText(result));
      setCopiedFindings(true);
      setTimeout(() => setCopiedFindings(false), 2200);
    } catch {
      // ignore clipboard errors
    }
  }, [result]);

  const handleCopyShareLink = useCallback(async () => {
    if (typeof window === 'undefined') return;
    try {
      const url = new URL(window.location.href);
      url.search = '';
      url.searchParams.set('domain', result.domain);
      await navigator.clipboard.writeText(url.toString());
      setCopiedShareLink(true);
      setTimeout(() => setCopiedShareLink(false), 2200);
    } catch {
      // ignore clipboard errors
    }
  }, [result.domain]);

  const handleCopyDevNote = useCallback(
    async (item: ActionItem) => {
      try {
        await navigator.clipboard.writeText(buildIssueDeveloperNote(result.domain, item));
        setCopiedIssueId(item.id);
        setTimeout(() => {
          setCopiedIssueId((prev) => (prev === item.id ? null : prev));
        }, 2200);
      } catch {
        // ignore clipboard errors
      }
    },
    [result.domain]
  );

  const topRailColor: CheckStatus =
    plan.criticalCount > 0 || result.overallStatus === 'FAIL'
      ? 'FAIL'
      : plan.warningCount > 0 || result.overallStatus === 'WARN'
        ? 'WARN'
        : plan.hasIncompleteChecks
          ? 'UNAVAILABLE'
          : 'PASS';

  const topBorderClass =
    topRailColor === 'FAIL'
      ? 'border-l-[6px] border-l-[#C81E1E] dark:border-l-[#DC2626]'
      : topRailColor === 'WARN'
        ? 'border-l-[6px] border-l-[#D49B00] dark:border-l-[#F5C423]'
        : topRailColor === 'UNAVAILABLE'
          ? 'border-l-[6px] border-l-[#73736D] dark:border-l-[#6B6A62]'
          : 'border-l-[6px] border-l-[#B7F52A] dark:border-l-[#B7F52A]';

  const displayScore = result.scoring ? result.scoring.overallScore : result.score;
  const headingId = inModal ? 'modal-report' : 'inline-report';

  return (
    <div className="space-y-6">
      {brandContext && (
        <div className="flex items-start gap-3 border-2 border-[#111111] border-l-[6px] border-l-[#111111] bg-white px-4 py-3.5 text-sm dark:border-[#353530] dark:border-l-[#B7F52A] dark:bg-[#1A1A18]">
          <Building2
            className="mt-0.5 h-5 w-5 shrink-0 text-[#111111] dark:text-[#B7F52A]"
            aria-hidden="true"
          />
          <div>
            <div className="font-bold text-[#111111] dark:text-[#F5F4EF]">
              Public technical lookup for {result.domain} ({brandContext.brand})
            </div>
            <p className="mt-0.5 text-xs leading-relaxed text-[#2A2A28] sm:text-sm dark:text-[#D6D5CE]">
              This is an established corporate website ({brandContext.category}). These results show
              publicly visible DNS, SSL, and email settings for reference only, not settings for you
              to change.
            </p>
          </div>
        </div>
      )}

      {/* ==================================================================
          1. OVERALL DOMAIN STATUS
          ================================================================== */}
      <section
        aria-labelledby={`${headingId}-overall`}
        className={`brutal-card overflow-hidden p-5 sm:p-6 ${topBorderClass}`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <StatusPill
              status={
                plan.criticalCount > 0
                  ? 'FAIL'
                  : plan.warningCount > 0
                    ? 'WARN'
                    : plan.hasIncompleteChecks
                      ? 'UNAVAILABLE'
                      : result.overallStatus
              }
              label={
                plan.criticalCount > 0
                  ? 'Action needed'
                  : plan.warningCount > 0
                    ? 'Needs attention'
                    : plan.hasIncompleteChecks
                      ? 'Partially checked'
                      : 'Healthy'
              }
            />
            <span className="font-mono text-base font-bold tracking-tight text-[#111111] sm:text-lg">
              {result.domain}
            </span>
          </div>

          <div className="font-mono text-xs text-[#52524E]">
            Last scanned {formatScanTime(result.checkedAt)}
            {result.cached ? ' · Cached' : ''}
          </div>
        </div>

        {/* Honest Plain-Language Result & #1 Priority */}
        <h2
          id={`${headingId}-overall`}
          className="mt-4 font-display text-2xl font-bold leading-tight tracking-tight text-[#111111] sm:text-3xl"
        >
          {brandContext
            ? plan.criticalCount > 0
              ? `Public scan found ${plan.criticalCount} critical finding${plan.criticalCount === 1 ? '' : 's'} on ${result.domain}.`
              : plan.warningCount > 0
                ? `Public scan found ${plan.warningCount} warning${plan.warningCount === 1 ? '' : 's'} on ${result.domain}.`
                : `No major public configuration issues detected on ${result.domain}.`
            : plan.overallVerdict}
        </h2>
        <p className="mt-2 max-w-3xl text-sm leading-relaxed text-[#2A2A28] sm:text-base">
          {brandContext
            ? `External checks completed for ${brandContext.brand} (${brandContext.category}). Expand any section below to view public records.`
            : plan.nextStepSummary}
        </p>

        {/* Honest Incomplete Banner if important checks weren't run */}
        {plan.hasIncompleteChecks && (
          <div className="mt-3.5 flex items-start gap-2.5 border-2 border-[#111111]/35 bg-[#F7F6F2] px-3.5 py-2.5 text-xs leading-relaxed text-[#2A2A28] dark:border-[#4A4A43] dark:bg-[#232320]">
            <HelpCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#52524E]" aria-hidden="true" />
            <span>
              <strong className="font-semibold text-[#111111]">Important note:</strong>{' '}
              {plan.incompleteCount} check{plan.incompleteCount === 1 ? ' was' : 's were'} not
              completed (for example, DKIM needs a selector or your registry hides expiry dates).
              Those checks are listed clearly below and are not counted as passed.
            </span>
          </div>
        )}

        {/* Essential Summary Counts */}
        <div
          className={`mt-5 grid gap-2.5 ${
            plan.incompleteCount > 0 ? 'grid-cols-2 sm:grid-cols-4' : 'grid-cols-3'
          }`}
        >
          <div
            className={`border-2 border-[#111111] px-3.5 py-3 ${
              plan.criticalCount > 0
                ? 'bg-[#C81E1E] text-white dark:border-[#DC2626] dark:bg-[#DC2626]'
                : 'bg-[#F7F6F2] text-[#111111] dark:border-[#353530] dark:bg-[#232320]'
            }`}
          >
            <div
              className={`flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider ${
                plan.criticalCount > 0 ? 'text-white/90' : 'text-[#52524E]'
              }`}
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Critical</span>
            </div>
            <div
              className={`mt-1 font-display text-2xl font-bold tabular-nums sm:text-3xl ${
                plan.criticalCount > 0 ? 'text-white' : 'text-[#111111]'
              }`}
            >
              {plan.criticalCount}
            </div>
          </div>

          <div
            className={`border-2 border-[#111111] px-3.5 py-3 ${
              plan.warningCount > 0
                ? 'bg-[#FFD026] text-[#111111] dark:border-[#F5C423] dark:bg-[#F5C423]'
                : 'bg-[#F7F6F2] text-[#111111] dark:border-[#353530] dark:bg-[#232320]'
            }`}
          >
            <div
              className={`flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider ${
                plan.warningCount > 0 ? 'text-[#111111]/85' : 'text-[#52524E]'
              }`}
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Warnings</span>
            </div>
            <div className="mt-1 font-display text-2xl font-bold tabular-nums text-[#111111] sm:text-3xl">
              {plan.warningCount}
            </div>
          </div>

          <div className="border-2 border-[#111111] bg-[#F7F6F2] px-3.5 py-3 dark:border-[#353530] dark:bg-[#232320]">
            <div className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52524E]">
              <CheckCircle2
                className="h-3.5 w-3.5 shrink-0 text-[#3F7A00] dark:text-[#B7F52A]"
                aria-hidden="true"
              />
              <span>Passed</span>
            </div>
            <div className="mt-1 font-display text-2xl font-bold tabular-nums text-[#111111] sm:text-3xl">
              {plan.passedCount}
            </div>
          </div>

          {plan.incompleteCount > 0 && (
            <div className="border-2 border-[#111111] bg-[#F7F6F2] px-3.5 py-3 dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52524E]">
                <HelpCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Not checked</span>
              </div>
              <div className="mt-1 font-display text-2xl font-bold tabular-nums text-[#111111] sm:text-3xl">
                {plan.incompleteCount}
              </div>
            </div>
          )}
        </div>

        {/* Secondary Health Score (Expandable Explanation) */}
        <details className="dc-disclosure mt-4 border border-[#111111]/20 bg-[#F7F6F2]/70 dark:border-[#353530] dark:bg-[#232320]">
          <summary className="flex min-h-[38px] cursor-pointer items-center justify-between gap-2 px-3.5 py-2 text-xs text-[#2A2A28] hover:bg-[#F7F6F2] dark:hover:bg-[#232320]">
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-mono font-semibold text-[#111111] tabular-nums">
                Health score: {displayScore !== null ? `${displayScore}/100` : 'N/A'}
              </span>
              {result.scoring && (
                <span className="text-[#52524E] tabular-nums">
                  ({result.scoring.coverage.percentage}% of checks completed)
                </span>
              )}
              <span className="underline decoration-dotted underline-offset-4">
                What does this measure?
              </span>
            </span>
            <ChevronDown className="dc-chevron h-4 w-4 shrink-0 text-[#52524E]" aria-hidden="true" />
          </summary>
          <div className="space-y-2.5 border-t border-[#111111]/15 px-3.5 py-3 text-xs leading-relaxed text-[#2A2A28] dark:border-white/10">
            <p>
              The health score summarizes how many public checks passed across website security,
              email authentication, DNS setup, and registration. Checks that could not be completed
              (such as DKIM without a selector or hidden expiry dates) are excluded instead of
              counted against you.
            </p>
            {result.scoring && (
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
                {Object.values(result.scoring.categories).map((cat) => (
                  <div
                    key={cat.key}
                    className="border border-[#111111]/20 bg-white px-2.5 py-2 font-mono text-[11px] dark:border-[#353530] dark:bg-[#1A1A18]"
                  >
                    <div className="truncate font-semibold text-[#111111]">{cat.label}</div>
                    <div className="mt-1 tabular-nums text-[#52524E]">
                      {cat.score !== null ? `${cat.score}/100` : 'N/A'} ({cat.coverage.tested}/
                      {cat.coverage.total})
                    </div>
                  </div>
                ))}
              </div>
            )}
            {result.scoring && result.scoring.deductions.length > 0 && (
              <ul className="space-y-1 font-mono text-[11px] text-[#52524E]">
                {result.scoring.deductions.map((d, i) => (
                  <li key={`${d.checkName}-${i}`}>
                    &bull; <strong>-{d.pointsDeducted} pts</strong> ({d.checkName}): {d.reason}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </details>

        {/* Step 5: Verify & Share Action Bar */}
        <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-[#111111]/12 pt-4 dark:border-white/10">
          <button
            type="button"
            disabled={isScanning}
            onClick={() => onRecheck(result.domain)}
            className="brutal-btn brutal-btn-primary min-h-[40px] px-4 text-xs"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />
                <span>Checking...</span>
              </>
            ) : (
              <>
                <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Run check again</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => void handleCopyFindings()}
            className="brutal-btn brutal-btn-secondary min-h-[40px] px-3.5 text-xs"
          >
            {copiedFindings ? (
              <>
                <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Copied findings</span>
              </>
            ) : (
              <>
                <ClipboardCopy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Copy findings</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => void handleCopyShareLink()}
            className="brutal-btn brutal-btn-secondary min-h-[40px] px-3.5 text-xs"
          >
            {copiedShareLink ? (
              <>
                <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Link copied</span>
              </>
            ) : (
              <>
                <Share2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Share results</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onTogglePdf}
            className={`brutal-btn min-h-[40px] px-3.5 text-xs ${
              pdfPanelOpen ? 'brutal-btn-dark' : 'brutal-btn-secondary'
            }`}
          >
            <FileText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Export PDF</span>
          </button>

          <button
            type="button"
            onClick={onDownloadCsv}
            className="brutal-btn brutal-btn-secondary min-h-[40px] px-3.5 text-xs"
          >
            <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Export CSV</span>
          </button>
        </div>

        {/* Comparison with previous scan (Verify step) */}
        {comparison && (
          <div
            role="status"
            aria-live="polite"
            className="mt-4 border-2 border-[#111111] bg-[#B7F52A]/25 p-3.5 text-xs text-[#111111] dark:border-[#B7F52A]/60 dark:bg-[#B7F52A]/10 dark:text-[#F5F4EF]"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong className="font-mono uppercase tracking-wider">
                Compared with your scan at {formatScanTime(comparison.previousCheckedAt)}
              </strong>
              {comparison.scoreDelta !== null && comparison.scoreDelta !== 0 && (
                <span className="font-mono font-bold tabular-nums">
                  Score {comparison.scoreDelta > 0 ? `+${comparison.scoreDelta}` : comparison.scoreDelta}
                </span>
              )}
            </div>
            {!comparison.hasChanges ? (
              <p className="mt-1">
                No changes since the previous scan ({comparison.remainingCount} issue
                {comparison.remainingCount === 1 ? '' : 's'} remaining). DNS changes can take 5–30
                minutes to show up.
              </p>
            ) : (
              <div className="mt-2 space-y-1">
                {comparison.resolved.length > 0 && (
                  <p>
                    <strong>Fixed ({comparison.resolved.length}):</strong>{' '}
                    {comparison.resolved.map((i) => i.title).join('; ')}
                  </p>
                )}
                {comparison.introduced.length > 0 && (
                  <p>
                    <strong>New issues ({comparison.introduced.length}):</strong>{' '}
                    {comparison.introduced.map((i) => i.title).join('; ')}
                  </p>
                )}
                {comparison.remainingCount > 0 && (
                  <p>
                    <strong>Still open ({comparison.remainingCount}):</strong> Review the list below.
                  </p>
                )}
              </div>
            )}
          </div>
        )}
      </section>

      {/* ==================================================================
          2. ISSUES REQUIRING ATTENTION (Failed before warnings)
          ================================================================== */}
      <section aria-labelledby={`${headingId}-issues`} className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2
            id={`${headingId}-issues`}
            className="font-display text-xl font-bold text-[#111111] sm:text-2xl"
          >
            Issues requiring attention ({actionableIssues.length})
          </h2>
          {actionableIssues.length > 0 && (
            <span className="text-xs text-[#52524E]">Sorted most urgent first</span>
          )}
        </div>

        {actionableIssues.length > 0 ? (
          <div className="space-y-3.5">
            {actionableIssues.map((item) => (
              <ActionIssueCard
                key={item.id}
                domain={result.domain}
                item={item}
                isScanning={isScanning}
                copiedId={copiedIssueId}
                onCopyDevNote={handleCopyDevNote}
                onJumpToTech={handleJumpToTech}
                onRecheck={onRecheck}
              />
            ))}
          </div>
        ) : (
          <div className="border-2 border-[#111111] bg-white p-4 text-sm text-[#111111] dark:border-[#353530] dark:bg-[#1A1A18]">
            <div className="flex items-center gap-2 font-semibold">
              <CheckCircle2
                className="h-4 w-4 shrink-0 text-[#3F7A00] dark:text-[#B7F52A]"
                aria-hidden="true"
              />
              <span>No critical problems or warnings found in the completed checks.</span>
            </div>
            {plan.hasIncompleteChecks && (
              <p className="mt-1.5 text-xs text-[#52524E]">
                Remember: {plan.incompleteCount} check{plan.incompleteCount === 1 ? ' was' : 's were'}{' '}
                not tested or unavailable (see the sections below for details).
              </p>
            )}
          </div>
        )}
      </section>

      {/* ==================================================================
          3–6. GROUPED HEALTH SECTIONS (Exact order: Website, Email, DNS, Registration)
          ================================================================== */}
      <div className="space-y-4">
        {groups.map((group) => (
          <section
            key={group.key}
            aria-labelledby={`${headingId}-group-${group.key}`}
            className="brutal-card overflow-hidden"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#111111] bg-[#F7F6F2] px-4 py-3 sm:px-5 dark:border-[#353530] dark:bg-[#232320]">
              <div className="flex min-w-0 items-center gap-2.5">
                <GroupIcon group={group.key} />
                <div className="min-w-0">
                  <h2
                    id={`${headingId}-group-${group.key}`}
                    className="font-display text-base font-bold leading-tight text-[#111111] sm:text-lg"
                  >
                    {group.title}
                  </h2>
                  <p className="text-xs text-[#52524E]">{group.description}</p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] text-[#52524E]">
                  {formatGroupSummary(
                    group.criticalCount,
                    group.warningCount,
                    group.incompleteCount,
                    group.passedCount
                  )}
                </span>
              </div>
            </div>

            <div>
              {group.checks.map((check) => (
                <CompactCheckRow
                  key={check.id}
                  check={check}
                  onJumpToTech={handleJumpToTech}
                />
              ))}
            </div>
          </section>
        ))}
      </div>

      {/* ==================================================================
          7. ALL DIAGNOSTIC CHECKS (Compact, filterable, severity-sorted list)
          ================================================================== */}
      <section
        aria-labelledby={`${headingId}-all-checks`}
        className="brutal-card overflow-hidden"
      >
        <div className="flex flex-col gap-3 border-b-2 border-[#111111] bg-[#F7F6F2] px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:px-5 dark:border-[#353530] dark:bg-[#232320]">
          <div>
            <h2
              id={`${headingId}-all-checks`}
              className="font-display text-base font-bold text-[#111111] sm:text-lg"
            >
              All diagnostic checks ({allChecksSorted.length})
            </h2>
            <p className="text-xs text-[#52524E]">
              Tap any row to see technical evidence and record details.
            </p>
          </div>

          <div
            role="group"
            aria-label="Filter diagnostic checks"
            className="flex flex-wrap gap-1.5"
          >
            {(
              [
                { id: 'all', label: `All (${allChecksSorted.length})` },
                { id: 'attention', label: `Needs attention (${attentionCount})` },
                { id: 'passed', label: `Passed (${passedCheckCount})` },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                aria-pressed={checksFilter === opt.id}
                onClick={() => setChecksFilter(opt.id)}
                className={`min-h-[34px] cursor-pointer border-2 border-[#111111] px-2.5 font-mono text-[11px] font-semibold transition-colors ${
                  checksFilter === opt.id
                    ? 'bg-[#111111] text-[#B7F52A] dark:border-[#B7F52A]'
                    : 'bg-white text-[#111111] hover:bg-[#B7F52A]/35 dark:border-[#4A4A43] dark:bg-[#1A1A18]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div>
          {filteredAllChecks.length > 0 ? (
            filteredAllChecks.map((check) => (
              <CompactCheckRow
                key={`all-${check.id}`}
                check={check}
                showGroupTag
                onJumpToTech={handleJumpToTech}
              />
            ))
          ) : (
            <div className="px-4 py-6 text-center text-sm text-[#52524E]">
              No checks match this filter.
            </div>
          )}
        </div>
      </section>

      {/* ==================================================================
          8. ADVANCED TECHNICAL DETAILS (Collapsed by default)
          ================================================================== */}
      <section
        ref={techSectionRef}
        aria-labelledby={`${headingId}-advanced-details`}
        className="scroll-mt-24 border-2 border-[#111111] bg-white dark:border-[#353530] dark:bg-[#1A1A18]"
      >
        <button
          type="button"
          onClick={() => setTechOpen((open) => !open)}
          aria-expanded={techOpen}
          className="flex w-full cursor-pointer items-center justify-between gap-3 bg-[#111111] px-4 py-3.5 text-left text-white transition-colors hover:bg-[#1E1E1C] sm:px-5"
        >
          <div className="flex items-center gap-2.5">
            <Code2 className="h-4 w-4 shrink-0 text-[#B7F52A]" aria-hidden="true" />
            <div>
              <h2
                id={`${headingId}-advanced-details`}
                className="font-display text-base font-bold text-white"
              >
                Advanced technical details
              </h2>
              <p className="font-mono text-[11px] text-[#E5E5E0]/75">
                Raw DNS records, SPF chain, SSL certificate chain, headers, redirects, and JSON
              </p>
            </div>
          </div>
          <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center border border-[#B7F52A] text-[#B7F52A]">
            <ChevronDown
              className={`h-4 w-4 transition-transform duration-150 ${
                techOpen ? 'rotate-180' : ''
              }`}
              aria-hidden="true"
            />
          </span>
        </button>

        {techOpen && (
          <div className="p-4 sm:p-5">
            <TechnicalInspector
              result={result}
              activeTab={techTab}
              onTabChange={setTechTab}
            />
          </div>
        )}
      </section>

      <ScopeNoticeCallout title="What this check covers">
        {plan.scopeNote}
      </ScopeNoticeCallout>
    </div>
  );
});
