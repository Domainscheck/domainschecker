import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ClipboardList,
  Code2,
  Copy,
  HelpCircle,
  Share2,
  X,
} from 'lucide-react';
import type { DomainDiagnosticResult } from '../../types/diagnostics';
import { FixRecordBlock, ScopeNoticeCallout } from './FixRecordBlock';
import {
  buildDomainActionPlan,
  buildFixGuideText,
  buildIssueDeveloperNote,
  type ActionItem,
  type TechnicalTab,
} from './remediation';
import { StatusPill } from './StatusPill';

export type DrawerTab = TechnicalTab;

interface ResultDrawerProps {
  result: DomainDiagnosticResult | null;
  allResults?: readonly DomainDiagnosticResult[];
  initialTab?: DrawerTab;
  openTechnical?: boolean;
  onSelectResult?: (result: DomainDiagnosticResult) => void;
  onClose: () => void;
}

const TECH_TABS: ReadonlyArray<{ id: TechnicalTab; label: string }> = [
  { id: 'dns', label: 'DNS & Mail' },
  { id: 'email', label: 'SPF & DMARC' },
  { id: 'ssl', label: 'SSL Certificate' },
  { id: 'security', label: 'Safety' },
  { id: 'rdap', label: 'Renewal' },
  { id: 'redirect', label: 'Redirects' },
  { id: 'json', label: 'Raw JSON' },
];

interface IssueCardProps {
  domain: string;
  item: ActionItem;
  copiedId: string | null;
  onShare: (item: ActionItem) => void;
  onInspectTech: (tab: TechnicalTab) => void;
}

const IssueCard = memo(function IssueCard({
  item,
  copiedId,
  onShare,
  onInspectTech,
}: IssueCardProps) {
  const isCritical = item.severity === 'FAIL';
  const isOptional =
    item.severity === 'INFO' ||
    item.severity === 'NOT_CONFIGURED' ||
    item.severity === 'NOT_TESTED';
  const isCopied = copiedId === item.id;

  const accentBorder = isCritical
    ? 'border-l-[6px] border-l-[#FF4D4D]'
    : isOptional
      ? 'border-l-[6px] border-l-[#52524E]'
      : 'border-l-[6px] border-l-[#FFD026]';

  return (
    <article className={`border-2 border-[#111111] bg-white p-4 sm:p-5 ${accentBorder}`}>
      {/* Card Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill status={item.severity} label={item.actionNeeded} />
          <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52524E]">
            {item.category}
          </span>
        </div>

        <button
          type="button"
          onClick={() => onShare(item)}
          className={`inline-flex h-8 cursor-pointer items-center justify-center gap-1.5 border-2 border-[#111111] px-2.5 font-mono text-[11px] font-semibold leading-none transition-colors ${
            isCopied
              ? 'bg-[#B7F52A] text-[#111111]'
              : 'bg-[#F7F6F2] text-[#111111] hover:bg-[#B7F52A]'
          }`}
        >
          {isCopied ? (
            <>
              <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Copied for developer</span>
            </>
          ) : (
            <>
              <Share2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Share with developer</span>
            </>
          )}
        </button>
      </div>

      {/* Problem Title */}
      <h4 className="mt-3 text-base font-bold leading-snug text-[#111111] sm:text-lg">
        {item.title}
      </h4>

      {/* Everyday Meaning & Why It Matters */}
      <div className="mt-2 space-y-1.5 text-sm leading-relaxed text-[#2A2A28]">
        <p>
          <strong className="font-semibold text-[#111111]">What this means:</strong>{' '}
          {item.description}
        </p>
        <p>
          <strong className="font-semibold text-[#111111]">Why it matters:</strong> {item.impact}
        </p>
      </div>

      {/* Clear Next Step Immediately Underneath */}
      <div className="mt-3.5 border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
        <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#111111]">
          What to do next
        </div>
        <p className="mt-1 text-sm leading-relaxed text-[#111111]">{item.fix}</p>
        {item.fixRecord && <FixRecordBlock fixRecord={item.fixRecord} />}
        {item.manualSteps && item.manualSteps.length > 0 && (
          <ol className="mt-2.5 list-decimal space-y-1 pl-5 text-xs leading-relaxed text-[#2A2A28]">
            {item.manualSteps.map((step, idx) => (
              <li key={idx}>{step}</li>
            ))}
          </ol>
        )}
      </div>

      {/* Optional Compact Technical Proof + Jump to Technical Tab */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="min-w-0 flex-1 font-mono text-[11px] text-[#52524E]">
          {item.technicalDetails[0] ? (
            <span className="break-words">{item.technicalDetails[0]}</span>
          ) : null}
        </div>
        <button
          type="button"
          onClick={() => onInspectTech(item.tab)}
          className="inline-flex shrink-0 cursor-pointer items-center gap-1 font-mono text-[11px] font-semibold text-[#111111] underline decoration-2 underline-offset-4 hover:bg-[#B7F52A]"
        >
          View technical data
        </button>
      </div>
    </article>
  );
});

export const ResultDrawer = memo(function ResultDrawer({
  result,
  allResults = [],
  initialTab = 'dns',
  openTechnical = false,
  onSelectResult,
  onClose,
}: ResultDrawerProps) {
  const [techTab, setTechTab] = useState<TechnicalTab>(initialTab);
  const [techOpen, setTechOpen] = useState(openTechnical);
  const [copiedJson, setCopiedJson] = useState(false);
  const [copiedGuide, setCopiedGuide] = useState(false);
  const [copiedIssueId, setCopiedIssueId] = useState<string | null>(null);
  const [mounted, setMounted] = useState(false);

  const scrollBodyRef = useRef<HTMLDivElement | null>(null);
  const techSectionRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    setMounted(true);
  }, []);

  const actionPlan = useMemo(
    () => (result ? buildDomainActionPlan(result) : null),
    [result]
  );

  const currentIndex = useMemo(() => {
    if (!result || allResults.length === 0) return -1;
    return allResults.findIndex((r) => r.domain === result.domain);
  }, [result, allResults]);

  // Reset scroll position and sync initial technical tab when switching inspected domain
  useEffect(() => {
    setTechTab(initialTab);
    setTechOpen(openTechnical);
    setCopiedIssueId(null);
    setCopiedGuide(false);
    setCopiedJson(false);
    if (openTechnical) {
      requestAnimationFrame(() => {
        techSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    } else if (scrollBodyRef.current) {
      scrollBodyRef.current.scrollTop = 0;
    }
  }, [initialTab, openTechnical, result?.domain]);

  // Strict body scroll lock with scrollbar compensation to prevent background scroll & layout shift
  useEffect(() => {
    if (!result) return;
    const prevOverflow = document.body.style.overflow;
    const prevPaddingRight = document.body.style.paddingRight;
    const scrollbarWidth = window.innerWidth - document.documentElement.clientWidth;

    document.body.style.overflow = 'hidden';
    if (scrollbarWidth > 0) {
      document.body.style.paddingRight = `${scrollbarWidth}px`;
    }

    return () => {
      document.body.style.overflow = prevOverflow;
      document.body.style.paddingRight = prevPaddingRight;
    };
  }, [result !== null]);

  // Keyboard shortcuts: Escape to close, Left/Right arrows to step through multiple websites
  useEffect(() => {
    if (!result) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      const targetTag = (e.target as HTMLElement | null)?.tagName;
      if (targetTag === 'SELECT' || targetTag === 'INPUT' || targetTag === 'TEXTAREA') return;

      if (allResults.length > 1 && onSelectResult && currentIndex !== -1) {
        if (e.key === 'ArrowLeft' && currentIndex > 0) {
          e.preventDefault();
          onSelectResult(allResults[currentIndex - 1]!);
        } else if (e.key === 'ArrowRight' && currentIndex < allResults.length - 1) {
          e.preventDefault();
          onSelectResult(allResults[currentIndex + 1]!);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [result, allResults, currentIndex, onSelectResult, onClose]);

  const handleShareIssue = useCallback(
    async (item: ActionItem) => {
      if (!result) return;
      const text = buildIssueDeveloperNote(result.domain, item);
      try {
        await navigator.clipboard.writeText(text);
        setCopiedIssueId(item.id);
        setTimeout(() => {
          setCopiedIssueId((prev) => (prev === item.id ? null : prev));
        }, 2200);
      } catch {
        // ignore clipboard errors
      }
    },
    [result]
  );

  const handleCopyFullGuide = useCallback(async () => {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(buildFixGuideText(result));
      setCopiedGuide(true);
      setTimeout(() => setCopiedGuide(false), 2200);
    } catch {
      // ignore clipboard errors
    }
  }, [result]);

  const handleCopyRawJson = useCallback(async () => {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(result, null, 2));
      setCopiedJson(true);
      setTimeout(() => setCopiedJson(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  }, [result]);

  const handleInspectTech = useCallback((tab: TechnicalTab) => {
    setTechTab(tab);
    setTechOpen(true);
    requestAnimationFrame(() => {
      techSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  }, []);

  if (!mounted || !result || !actionPlan) return null;

  const hasMultiple = allResults.length > 1 && onSelectResult && currentIndex !== -1;

  const modalContent = (
    <div
      className="modal-backdrop-enter fixed inset-0 z-[100] flex items-end justify-center overflow-hidden overscroll-contain bg-[#111111]/70 backdrop-blur-[2px] sm:items-center sm:p-4 md:p-6"
      role="dialog"
      aria-modal="true"
      aria-labelledby="inspection-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-panel-enter flex h-[100dvh] w-full flex-col overflow-hidden bg-[#F7F6F2] sm:h-[90dvh] sm:max-h-[900px] sm:max-w-4xl sm:border-2 sm:border-[#111111] sm:shadow-[6px_6px_0px_#111111]">
        {/* Fixed Top Header (Always Accessible, Never Scrolls Away) */}
        <header className="shrink-0 border-b-2 border-[#111111] bg-[#111111] px-4 py-3.5 text-[#F7F6F2] sm:px-6 sm:py-4">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill status={result.overallStatus} />
                <span className="inline-flex h-6 items-center border border-[#E5E5E0]/40 px-2 font-mono text-[11px] font-semibold leading-none text-[#B7F52A]">
                  SCORE {result.scoring ? (result.scoring.overallScore ?? 'N/A') : result.score}
                  {result.scoring?.overallScore === null ? '' : '/100'}
                </span>
                {result.scoring && (
                  <span className="inline-flex h-6 items-center border border-[#E5E5E0]/30 px-2 font-mono text-[11px] leading-none text-[#E5E5E0]">
                    COVERAGE {result.scoring.coverage.tested}/{result.scoring.coverage.total} (
                    {result.scoring.coverage.percentage}%)
                  </span>
                )}
                <span className="font-mono text-[11px] text-[#E5E5E0]/70">
                  Checked in {(result.durationMs / 1000).toFixed(2)}s
                </span>
              </div>
              <h2
                id="inspection-modal-title"
                className="mt-2 truncate font-mono text-lg font-bold text-white sm:text-2xl"
              >
                {result.domain}
              </h2>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={handleCopyFullGuide}
                className="hidden h-9 cursor-pointer items-center justify-center gap-1.5 border-2 border-[#B7F52A] bg-[#B7F52A] px-3 font-mono text-xs font-bold leading-none text-[#111111] transition-colors hover:bg-white dark:hover:border-[#FF914D] dark:hover:bg-[#FF914D] dark:hover:text-[#0B0C0F] sm:inline-flex"
              >
                {copiedGuide ? (
                  <>
                    <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>COPIED REPORT</span>
                  </>
                ) : (
                  <>
                    <ClipboardList className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>COPY FULL REPORT</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={onClose}
                aria-label="Close report"
                className="inline-flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center border-2 border-[#E5E5E0]/50 bg-black text-white transition-colors hover:border-[#B7F52A] hover:bg-[#B7F52A] hover:text-[#111111] dark:hover:text-[#0B0C0F]"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
          </div>

          {/* Multi-Website Switcher Bar (When 2+ Websites Were Checked) */}
          {hasMultiple && (
            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0]/20 pt-3">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] uppercase tracking-wider text-[#E5E5E0]/70">
                  Website {currentIndex + 1} of {allResults.length}
                </span>
                <label className="sr-only" htmlFor="modal-site-switcher">
                  Switch inspected website
                </label>
                <select
                  id="modal-site-switcher"
                  value={result.domain}
                  onChange={(e) => {
                    const next = allResults.find((r) => r.domain === e.target.value);
                    if (next) onSelectResult(next);
                  }}
                  className="h-8 max-w-[200px] border border-[#E5E5E0]/40 bg-black px-2 font-mono text-xs text-white focus:border-[#B7F52A] focus:outline-none sm:max-w-[260px]"
                >
                  {allResults.map((r) => (
                    <option key={r.domain} value={r.domain}>
                      {r.domain} ({r.overallStatus === 'FAIL' ? 'Critical' : r.overallStatus === 'WARN' ? 'Warning' : r.overallStatus === 'PASS' ? 'Healthy' : 'N/A'})
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={currentIndex <= 0}
                  onClick={() => onSelectResult(allResults[currentIndex - 1]!)}
                  className="inline-flex h-8 cursor-pointer items-center justify-center gap-1 border border-[#E5E5E0]/40 bg-black px-2.5 font-mono text-xs text-white transition-colors hover:border-[#B7F52A] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Prev</span>
                </button>
                <button
                  type="button"
                  disabled={currentIndex >= allResults.length - 1}
                  onClick={() => onSelectResult(allResults[currentIndex + 1]!)}
                  className="inline-flex h-8 cursor-pointer items-center justify-center gap-1 border border-[#E5E5E0]/40 bg-black px-2.5 font-mono text-xs text-white transition-colors hover:border-[#B7F52A] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <span>Next</span>
                  <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          )}
        </header>

        {/* Single Independent Scrollable Body (Zero Nested Scrollbars) */}
        <div
          ref={scrollBodyRef}
          className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4 sm:p-6"
        >
          <div className="space-y-6">
            {/* Top Executive Summary: Immediately Answers "What Is Wrong With My Website?" */}
            <section
              aria-label="Website health summary"
              className="border-2 border-[#111111] bg-white p-4 shadow-[3px_3px_0px_#111111] sm:p-5"
            >
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0">
                  <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52524E]">
                    What we found
                  </div>
                  <h3 className="mt-1 text-xl font-bold leading-tight text-[#111111] sm:text-2xl">
                    {actionPlan.headline}
                  </h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#2A2A28]">
                    {actionPlan.summary}
                  </p>
                </div>

                {/* Mobile Copy Full Report button */}
                <button
                  type="button"
                  onClick={handleCopyFullGuide}
                  className="brutal-btn brutal-btn-primary h-9 shrink-0 px-3 font-mono text-xs sm:hidden"
                >
                  {copiedGuide ? (
                    <>
                      <Check className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>COPIED REPORT</span>
                    </>
                  ) : (
                    <>
                      <ClipboardList className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>COPY FULL REPORT</span>
                    </>
                  )}
                </button>
              </div>

              {/* Consistent 3-Metric Summary Strip */}
              <div className="mt-4 grid grid-cols-3 gap-2.5 border-t-2 border-[#111111]/10 pt-4">
                <div className="border-2 border-[#111111] bg-[#FF4D4D]/10 px-3 py-2.5">
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E]">
                    Action Needed
                  </div>
                  <div className="mt-0.5 font-display text-2xl font-bold tabular-nums text-[#111111]">
                    {actionPlan.criticalCount}
                  </div>
                </div>
                <div className="border-2 border-[#111111] bg-[#FFD026]/20 px-3 py-2.5">
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E]">
                    Recommended
                  </div>
                  <div className="mt-0.5 font-display text-2xl font-bold tabular-nums text-[#111111]">
                    {actionPlan.warningCount}
                  </div>
                </div>
                <div className="border-2 border-[#111111] bg-[#B7F52A]/30 px-3 py-2.5 dark:bg-[#2EE59D]/15">
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E]">
                    Working Well
                  </div>
                  <div className="mt-0.5 font-display text-2xl font-bold tabular-nums text-[#111111]">
                    {actionPlan.passedCount}
                  </div>
                </div>
              </div>

              <ScopeNoticeCallout>{actionPlan.scopeNote}</ScopeNoticeCallout>

              {/* Category Scores & Score Deductions Breakdown */}
              {result.scoring && (
                <div className="mt-4 space-y-3 border-t border-[#111111]/12 pt-4 dark:border-white/10">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#52524E] dark:text-[#94A3B8]">
                      Category Scores &amp; Coverage ({result.scoring.coverage.percentage}% tested)
                    </span>
                    {result.scoring.inconclusive && (
                      <span className="font-mono text-[11px] font-semibold text-[#7A5600]">
                        Partial scan — unavailable checks excluded from denominator
                      </span>
                    )}
                  </div>
                  <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                    {Object.values(result.scoring.categories).map((cat) => (
                      <div
                        key={cat.key}
                        className="flex flex-col justify-between border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs dark:border-[#2C3240] dark:bg-[#191D27]"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-semibold leading-snug text-[#111111]">
                            {cat.label}
                          </span>
                          <StatusPill status={cat.status} compact />
                        </div>
                        <div className="mt-3 flex items-baseline justify-between gap-2">
                          <div className="flex items-baseline gap-0.5 tabular-nums">
                            <span className="font-display text-xl font-bold leading-none text-[#111111]">
                              {cat.score !== null ? cat.score : 'N/A'}
                            </span>
                            {cat.score !== null && (
                              <span className="font-mono text-[10px] text-[#52524E]">/100</span>
                            )}
                          </div>
                          <span className="text-[10px] tabular-nums text-[#52524E]">
                            {cat.coverage.tested}/{cat.coverage.total} tested
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                  {result.scoring.deductions.length > 0 && (
                    <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-[11px]">
                      <div className="font-bold uppercase text-[#111111]">
                        Score Deductions ({result.scoring.deductions.length})
                      </div>
                      <ul className="mt-1.5 space-y-1 text-[#2A2A28]">
                        {result.scoring.deductions.map((d, i) => (
                          <li key={`${d.category}-${d.checkName}-${i}`}>
                            <strong>-{d.pointsDeducted} pts</strong> [{d.checkName} / {d.status}]:{' '}
                            {d.reason}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  <p className="font-mono text-[10px] leading-relaxed text-[#52524E]">
                    {result.scoring.methodology}
                  </p>
                </div>
              )}
            </section>

            {/* 1. ACTION NEEDED FIRST */}
            {actionPlan.criticalItems.length > 0 && (
              <section aria-labelledby="section-critical-heading" className="space-y-3">
                <div className="flex items-center gap-2">
                  <AlertCircle className="h-5 w-5 shrink-0 text-[#FF4D4D]" aria-hidden="true" />
                  <h3 id="section-critical-heading" className="text-lg font-bold text-[#111111]">
                    What Needs Action First ({actionPlan.criticalItems.length})
                  </h3>
                </div>
                <p className="text-xs text-[#52524E]">
                  Handle these first. They can stop visitors from opening your website, show a
                  browser warning, or cause business emails to bounce or land in spam.
                </p>
                <div className="space-y-3">
                  {actionPlan.criticalItems.map((item) => (
                    <IssueCard
                      key={item.id}
                      domain={result.domain}
                      item={item}
                      copiedId={copiedIssueId}
                      onShare={handleShareIssue}
                      onInspectTech={handleInspectTech}
                    />
                  ))}
                </div>
              </section>
            )}

            {/* 2. RECOMMENDED IMPROVEMENTS */}
            {actionPlan.warningItems.length > 0 && (
              <section aria-labelledby="section-warnings-heading" className="space-y-3">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5 shrink-0 text-[#B8860B]" aria-hidden="true" />
                  <h3 id="section-warnings-heading" className="text-lg font-bold text-[#111111]">
                    Recommended Improvements ({actionPlan.warningItems.length})
                  </h3>
                </div>
                <p className="text-xs text-[#52524E]">
                  Your site is working right now, but taking care of these items will make your
                  connection and email setup more reliable.
                </p>
                <div className="space-y-3">
                  {actionPlan.warningItems.map((item) => (
                    <IssueCard
                      key={item.id}
                      domain={result.domain}
                      item={item}
                      copiedId={copiedIssueId}
                      onShare={handleShareIssue}
                      onInspectTech={handleInspectTech}
                    />
                  ))}
                </div>
              </section>
            )}

            {/* Unavailable Checks (If Any) */}
            {actionPlan.unavailableItems.length > 0 && (
              <section aria-labelledby="section-unavailable-heading" className="space-y-3">
                <div className="flex items-center gap-2">
                  <HelpCircle className="h-5 w-5 shrink-0 text-[#52524E]" aria-hidden="true" />
                  <h3 id="section-unavailable-heading" className="text-lg font-bold text-[#111111]">
                    Could Not Verify Automatically ({actionPlan.unavailableItems.length})
                  </h3>
                </div>
                <div className="space-y-2.5">
                  {actionPlan.unavailableItems.map((item) => (
                    <div
                      key={item.id}
                      className="border-2 border-[#111111] bg-white p-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                          {item.category}
                        </span>
                        <StatusPill status="UNAVAILABLE" label={item.actionNeeded} />
                      </div>
                      <h4 className="mt-1.5 text-sm font-bold text-[#111111]">{item.title}</h4>
                      <p className="mt-1 text-xs leading-relaxed text-[#2A2A28]">{item.description}</p>
                      <p className="mt-1.5 text-xs font-medium leading-relaxed text-[#111111]">
                        {item.fix}
                      </p>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Not Tested Checks (If Any, e.g., DKIM without selector) */}
            {actionPlan.notTestedItems.length > 0 && (
              <section aria-labelledby="section-not-tested-heading" className="space-y-3">
                <div className="flex items-center gap-2">
                  <HelpCircle className="h-5 w-5 shrink-0 text-[#52524E]" aria-hidden="true" />
                  <h3 id="section-not-tested-heading" className="text-lg font-bold text-[#111111]">
                    Not Tested ({actionPlan.notTestedItems.length})
                  </h3>
                </div>
                <div className="space-y-2.5">
                  {actionPlan.notTestedItems.map((item) => (
                    <div
                      key={item.id}
                      className="border-2 border-[#111111] bg-white p-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                          {item.category}
                        </span>
                        <StatusPill status="NOT_TESTED" />
                      </div>
                      <h4 className="mt-1.5 text-sm font-bold text-[#111111]">{item.title}</h4>
                      <p className="mt-1 text-xs leading-relaxed text-[#2A2A28]">{item.description}</p>
                      <p className="mt-1.5 text-xs font-medium leading-relaxed text-[#111111]">
                        {item.fix}
                      </p>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* 3. WHAT IS WORKING WELL */}
            {actionPlan.passedItems.length > 0 && (
              <section aria-labelledby="section-passed-heading" className="space-y-3">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-5 w-5 shrink-0 text-[#3F7A00]" aria-hidden="true" />
                  <h3 id="section-passed-heading" className="text-lg font-bold text-[#111111]">
                    What Is Working Well ({actionPlan.passedItems.length})
                  </h3>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  {actionPlan.passedItems.map((item) => (
                    <div
                      key={item.id}
                      className="border-2 border-[#111111] bg-white p-3.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#52524E]">
                          {item.category}
                        </span>
                        <StatusPill status="PASS" label="GOOD" compact />
                      </div>
                      <h4 className="mt-2 text-sm font-bold leading-snug text-[#111111]">
                        {item.title}
                      </h4>
                      <p className="mt-1 text-xs leading-relaxed text-[#52524E]">
                        {item.description}
                      </p>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* 4. OPTIONAL SECURITY ENHANCEMENTS (Calm, Non-Alarmist) */}
            {actionPlan.optionalItems.length > 0 && (
              <section aria-labelledby="section-optional-heading" className="space-y-3">
                <div className="flex items-center gap-2">
                  <HelpCircle className="h-5 w-5 shrink-0 text-[#52524E]" aria-hidden="true" />
                  <h3 id="section-optional-heading" className="text-lg font-bold text-[#111111]">
                    Optional Security Enhancements ({actionPlan.optionalItems.length})
                  </h3>
                </div>
                <p className="text-xs text-[#52524E]">
                  No urgent action is required. These are extra hardening settings many websites
                  skip, listed here in case you or your developer want added protection later.
                </p>
                <div className="space-y-3">
                  {actionPlan.optionalItems.map((item) => (
                    <IssueCard
                      key={item.id}
                      domain={result.domain}
                      item={item}
                      copiedId={copiedIssueId}
                      onShare={handleShareIssue}
                      onInspectTech={handleInspectTech}
                    />
                  ))}
                </div>
              </section>
            )}

            {/* 4. ADDITIONAL TECHNICAL INFORMATION (Fourth: Collapsible and Tabbed) */}
            <section
              ref={techSectionRef}
              aria-labelledby="section-technical-heading"
              className="border-2 border-[#111111] bg-white"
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
                    <h3 id="section-technical-heading" className="text-base font-bold text-white">
                      Additional Technical Information
                    </h3>
                    <p className="font-mono text-[11px] text-[#E5E5E0]/75">
                      Raw DNS records, SPF chain, SSL certificate details, redirects, and JSON
                    </p>
                  </div>
                </div>
                <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center border border-[#B7F52A] text-[#B7F52A]">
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
                  {/* Technical Sub-Tabs */}
                  <div className="flex flex-wrap gap-1.5 border-b-2 border-[#111111]/15 pb-3">
                    {TECH_TABS.map((tab) => (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setTechTab(tab.id)}
                        className={`inline-flex h-8 cursor-pointer items-center justify-center border-2 border-[#111111] px-2.5 font-mono text-[11px] font-semibold uppercase leading-none transition-colors ${
                          techTab === tab.id
                            ? 'bg-[#111111] text-[#B7F52A] dark:border-[#FF7A2F]'
                            : 'bg-[#F7F6F2] text-[#111111] hover:bg-[#B7F52A]/40'
                        }`}
                      >
                        {tab.label}
                      </button>
                    ))}
                  </div>

                  {/* Technical Panel Content */}
                  <div className="mt-4 text-sm">
                    {techTab === 'dns' && (
                      <div className="space-y-3">
                        {result.dns.mailProvider && (
                          <div className="border-2 border-[#111111] bg-[#B7F52A]/35 p-3 font-mono text-xs">
                            EMAIL PROVIDER DETECTED: <strong>{result.dns.mailProvider}</strong>
                          </div>
                        )}
                        <div className="grid gap-3 sm:grid-cols-2">
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                              IPv4 Addresses (A: {result.dns.a.length})
                            </div>
                            <div className="mt-1.5 space-y-1 font-mono text-xs">
                              {result.dns.a.length > 0 ? (
                                result.dns.a.map((ip) => <div key={ip}>{ip}</div>)
                              ) : (
                                <span className="text-[#52524E]">None found</span>
                              )}
                            </div>
                          </div>
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                              IPv6 Addresses (AAAA: {result.dns.aaaa.length})
                            </div>
                            <div className="mt-1.5 space-y-1 break-all font-mono text-xs">
                              {result.dns.aaaa.length > 0 ? (
                                result.dns.aaaa.map((ip) => <div key={ip}>{ip}</div>)
                              ) : (
                                <span className="text-[#52524E]">None found</span>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                          <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                            Reverse DNS (IPv4 &amp; IPv6 PTR + FCrDNS)
                          </div>
                          {result.dns.ptr.length > 0 ? (
                            <div className="mt-2 space-y-1.5 font-mono text-xs">
                              {result.dns.ptr.map((p) => (
                                <div
                                  key={p.ip}
                                  className="flex flex-wrap items-center justify-between gap-2 border-b border-[#111111]/10 pb-1.5 last:border-b-0 last:pb-0"
                                >
                                  <span className="font-semibold">
                                    [{p.ipFamily ?? (p.ip.includes(':') ? 'IPv6' : 'IPv4')}] {p.ip}
                                  </span>
                                  <span className="break-all text-[#2A2A28]">
                                    {p.hostnames.length > 0
                                      ? `${p.hostnames.join(', ')}${p.fcrdnsValid === true ? ' (FCrDNS PASS)' : p.fcrdnsValid === false ? ' (FCrDNS FAIL)' : ''}`
                                      : (p.error ?? 'No PTR record')}
                                  </span>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <div className="mt-1 font-mono text-xs text-[#52524E]">
                              No IPv4 or IPv6 server addresses to look up
                            </div>
                          )}
                        </div>

                        <div className="grid gap-3 sm:grid-cols-2">
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                              Mail Routing (MX: {result.dns.mx.length})
                            </div>
                            <div className="mt-1.5 space-y-1 font-mono text-xs">
                              {result.dns.mx.length > 0 ? (
                                result.dns.mx.map((m) => (
                                  <div
                                    key={`${m.priority}-${m.exchange}`}
                                    className="break-all"
                                  >
                                    [{m.priority}] {m.exchange || '(Null MX)'}
                                    {m.provider ? ` (${m.provider})` : ''}
                                    {m.resolvedIps && m.resolvedIps.length > 0
                                      ? ` -> ${m.resolvedIps[0]}`
                                      : m.resolvable === false && m.exchange
                                        ? ' [UNRESOLVABLE]'
                                        : ''}
                                  </div>
                                ))
                              ) : (
                                <span className="text-[#52524E]">None found</span>
                              )}
                            </div>
                          </div>
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                              Nameservers (NS: {result.dns.ns.length})
                            </div>
                            <div className="mt-1.5 space-y-1 break-all font-mono text-xs">
                              {result.dns.ns.length > 0 ? (
                                result.dns.ns.map((n) => <div key={n}>{n}</div>)
                              ) : (
                                <span className="text-[#52524E]">None found</span>
                              )}
                            </div>
                          </div>
                        </div>

                        {result.dns.soa && (
                          <div className="border-2 border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#E5E5E0]">
                            <div className="text-[#B7F52A]">SOA RECORD</div>
                            <div className="mt-1 break-all">
                              Primary NS: {result.dns.soa.nsname} | Contact:{' '}
                              {result.dns.soa.hostmaster}
                            </div>
                            <div>
                              Serial: {result.dns.soa.serial} | Refresh: {result.dns.soa.refresh}s |
                              Retry: {result.dns.soa.retry}s | Min TTL: {result.dns.soa.minttl}s
                            </div>
                          </div>
                        )}

                        {result.dns.txt.length > 0 && (
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                              TXT Records ({result.dns.txt.length})
                            </div>
                            <div className="mt-2 space-y-1.5 font-mono text-[11px]">
                              {result.dns.txt.map((t, idx) => (
                                <div
                                  key={idx}
                                  className="break-all border border-[#111111]/20 bg-white p-2"
                                >
                                  {t}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    {techTab === 'email' && (
                      <div className="space-y-3">
                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold uppercase">
                              SPF ({result.emailAuth.spf.lookupCount}/
                              {result.emailAuth.spf.maxLookups} lookups)
                            </span>
                            <StatusPill status={result.emailAuth.spf.status} />
                          </div>
                          <pre className="mt-2 overflow-x-auto border border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#B7F52A]">
                            {result.emailAuth.spf.record ?? 'No SPF record found'}
                          </pre>
                          {result.emailAuth.spf.chain.length > 0 && (
                            <div className="mt-3 space-y-1.5 font-mono text-[11px]">
                              {result.emailAuth.spf.chain.map((hop, idx) => (
                                <div
                                  key={`${hop.domain}-${idx}`}
                                  style={{ marginLeft: `${Math.min(hop.depth, 4) * 12}px` }}
                                  className="border-l-2 border-[#111111] bg-white p-2"
                                >
                                  <div className="font-semibold text-[#111111]">
                                    [Level {hop.depth}] {hop.domain}
                                  </div>
                                  <div className="mt-0.5 break-all text-[#52524E]">
                                    {hop.record ?? `Issue: ${hop.error ?? 'Missing SPF record'}`}
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>

                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold uppercase">
                              DMARC (_dmarc.{result.domain}) | p={result.emailAuth.dmarc.policy}
                            </span>
                            <StatusPill status={result.emailAuth.dmarc.status} />
                          </div>
                          <pre className="mt-2 overflow-x-auto border border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#F7F6F2]">
                            {result.emailAuth.dmarc.record ?? 'No DMARC record found'}
                          </pre>
                        </div>

                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold uppercase">
                              DKIM{result.emailAuth.dkim.selector ? ` (selector: ${result.emailAuth.dkim.selector})` : ''}
                            </span>
                            <StatusPill status={result.emailAuth.dkim.status} />
                          </div>
                          <div className="mt-1 text-xs text-[#2A2A28]">
                            {result.emailAuth.dkim.note}
                          </div>
                          {result.emailAuth.dkim.keyType && (
                            <div className="mt-1 font-mono text-[11px] text-[#52524E]">
                              Key: {result.emailAuth.dkim.keyType}
                              {result.emailAuth.dkim.keyBits ? ` (${result.emailAuth.dkim.keyBits}-bit)` : ''}
                              {result.emailAuth.dkim.cnameTarget ? ` | CNAME -> ${result.emailAuth.dkim.cnameTarget}` : ''}
                            </div>
                          )}
                        </div>

                        {result.emailAuth.mtaSts && (
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-xs font-bold uppercase">
                                MTA-STS (DNS + HTTPS Policy)
                              </span>
                              <StatusPill status={result.emailAuth.mtaSts.status} />
                            </div>
                            <div className="mt-1 font-mono text-xs text-[#2A2A28]">
                              DNS: {result.emailAuth.mtaSts.record ?? 'Not published'} | Policy:{' '}
                              {result.emailAuth.mtaSts.policyPresent
                                ? `mode=${result.emailAuth.mtaSts.mode}, max_age=${result.emailAuth.mtaSts.maxAge}s`
                                : 'Not fetched / missing'}
                            </div>
                          </div>
                        )}

                        {result.emailAuth.tlsRpt && (
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-xs font-bold uppercase">
                                SMTP TLS-RPT (_smtp._tls.{result.domain})
                              </span>
                              <StatusPill status={result.emailAuth.tlsRpt.status} />
                            </div>
                            <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                              {result.emailAuth.tlsRpt.record ?? 'Not configured (optional)'}
                            </div>
                          </div>
                        )}

                        {result.emailAuth.bimi && (
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-xs font-bold uppercase">
                                BIMI ({result.emailAuth.bimi.queryDomain})
                              </span>
                              <StatusPill status={result.emailAuth.bimi.status} />
                            </div>
                            <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                              {result.emailAuth.bimi.record ?? 'Not configured (optional)'}
                            </div>
                            <div className="mt-1 font-mono text-[11px] text-[#52524E]">
                              DMARC prerequisite (p=quarantine/reject):{' '}
                              {result.emailAuth.bimi.dmarcEligible ? 'Met' : 'Not met'}
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    {techTab === 'ssl' && (
                      <div className="space-y-3">
                        {result.ssl.errorCode && (
                          <div className="border-2 border-[#111111] bg-[#FF4D4D] p-3 font-mono text-xs font-semibold text-white">
                            ERROR CODE: {result.ssl.errorCode}
                            {result.ssl.error ? ` (${result.ssl.error})` : ''}
                          </div>
                        )}
                        <div className="grid gap-3 sm:grid-cols-2">
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs">
                            <div className="text-[10px] uppercase text-[#52524E]">
                              Protocol &amp; Cipher
                            </div>
                            <div className="mt-1 font-bold">{result.ssl.protocol ?? 'N/A'}</div>
                            <div className="mt-0.5 break-all text-[#2A2A28]">
                              {result.ssl.cipherName ?? 'N/A'}
                            </div>
                          </div>
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs">
                            <div className="text-[10px] uppercase text-[#52524E]">
                              Validity &amp; Chain
                            </div>
                            <div className="mt-1 font-bold">
                              {result.ssl.daysRemaining !== null
                                ? `${result.ssl.daysRemaining} days remaining`
                                : 'Unavailable'}
                            </div>
                            <div className="mt-0.5 text-[#2A2A28]">
                              Chain: {result.ssl.chainValid ? 'VERIFIED' : 'UNVERIFIED'} (
                              {result.ssl.chainLength} certificates)
                            </div>
                          </div>
                        </div>

                        <div className="space-y-1 border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs">
                          <div className="break-all">
                            <span className="text-[#52524E]">SUBJECT:</span>{' '}
                            {result.ssl.subject ?? 'N/A'}
                          </div>
                          <div className="break-all">
                            <span className="text-[#52524E]">ISSUER:</span>{' '}
                            {result.ssl.issuer ?? 'N/A'}
                          </div>
                          <div>
                            <span className="text-[#52524E]">VALID FROM:</span>{' '}
                            {result.ssl.validFrom ?? 'N/A'}
                          </div>
                          <div>
                            <span className="text-[#52524E]">EXPIRES ON:</span>{' '}
                            {result.ssl.validTo ?? 'N/A'}
                          </div>
                        </div>

                        {result.ssl.chain.length > 0 && (
                          <div className="border-2 border-[#111111] bg-[#111111] p-3.5 font-mono text-xs text-[#F7F6F2]">
                            <div className="text-[#B7F52A]">
                              CERTIFICATE CHAIN ({result.ssl.chain.length})
                            </div>
                            <div className="mt-2 space-y-2">
                              {result.ssl.chain.map((cert, idx) => (
                                <div
                                  key={cert.fingerprint256}
                                  className="border-l-2 border-[#B7F52A] pl-3"
                                >
                                  <div className="break-all font-bold text-white">
                                    [{idx}] {cert.subject}
                                  </div>
                                  <div className="break-all text-[11px] text-[#E5E5E0]/75">
                                    Issuer: {cert.issuer}
                                  </div>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {result.ssl.sans.length > 0 && (
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                              Covered Domains ({result.ssl.sanCount})
                            </div>
                            <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px]">
                              {result.ssl.sans.map((san) => (
                                <span
                                  key={san}
                                  className="border border-[#111111] bg-white px-1.5 py-0.5"
                                >
                                  {san}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    {techTab === 'security' && (
                      <div className="space-y-2.5">
                        {(result.security.mailReputation ?? result.security.dnsbl) && (
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-xs font-bold uppercase">
                                Mail Server Reputation (DNSBL)
                              </span>
                              <StatusPill
                                status={(result.security.mailReputation ?? result.security.dnsbl)!.status}
                              />
                            </div>
                            <p className="mt-1 font-mono text-xs text-[#2A2A28]">
                              {(result.security.mailReputation ?? result.security.dnsbl)!.note}
                            </p>
                            {(result.security.mailReputation ?? result.security.dnsbl)!.checkedIps.length > 0 && (
                              <div className="mt-1 font-mono text-[11px] text-[#52524E]">
                                Checked MX IPs:{' '}
                                {(result.security.mailReputation ?? result.security.dnsbl)!.checkedIps.join(', ')}
                              </div>
                            )}
                          </div>
                        )}
                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold uppercase">
                              Malware &amp; Phishing Feeds (URLhaus / OpenPhish)
                            </span>
                            <StatusPill status={result.security.threatIntel.status} />
                          </div>
                          <p className="mt-1 font-mono text-xs text-[#2A2A28]">
                            {result.security.threatIntel.note}
                          </p>
                          {result.security.threatIntel.feedLastUpdated && (
                            <div className="mt-1 font-mono text-[11px] text-[#52524E]">
                              Feed updated: {result.security.threatIntel.feedLastUpdated.slice(0, 16)}Z
                            </div>
                          )}
                        </div>
                        {result.security.httpHeaders && (
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-xs font-bold uppercase">
                                HTTP Security Headers
                              </span>
                              <StatusPill status={result.security.httpHeaders.status} />
                            </div>
                            <div className="mt-1.5 space-y-1 font-mono text-xs text-[#2A2A28]">
                              <div className="break-all">
                                CSP:{' '}
                                {result.security.httpHeaders.csp.present
                                  ? `Present (${result.security.httpHeaders.csp.strength ?? 'configured'})`
                                  : 'Not configured'}
                              </div>
                              <div>
                                X-Frame-Options:{' '}
                                {result.security.httpHeaders.xFrameOptions.value ??
                                  (result.security.httpHeaders.xFrameOptions.satisfiedByCsp
                                    ? 'Satisfied via CSP frame-ancestors'
                                    : 'Not configured')}
                              </div>
                              <div>
                                X-Content-Type-Options:{' '}
                                {result.security.httpHeaders.xContentTypeOptions.value ?? 'Not configured'}
                              </div>
                              {result.security.httpHeaders.referrerPolicy && (
                                <div>
                                  Referrer-Policy:{' '}
                                  {result.security.httpHeaders.referrerPolicy.value ?? 'Not configured'}
                                </div>
                              )}
                              {result.security.httpHeaders.permissionsPolicy && (
                                <div className="break-all">
                                  Permissions-Policy:{' '}
                                  {result.security.httpHeaders.permissionsPolicy.present
                                    ? 'Present'
                                    : 'Not configured'}
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold uppercase">
                              DNSSEC ({result.security.dnssec.validationState ?? 'checked'})
                            </span>
                            <StatusPill status={result.security.dnssec.status} />
                          </div>
                          <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                            {result.security.dnssec.notes?.[0] ??
                              (result.security.dnssec.hasDsRecord
                                ? result.security.dnssec.records.join('\n')
                                : 'Unsigned / not configured')}
                          </div>
                        </div>
                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold uppercase">
                              CAA Records ({result.security.caa.records.length})
                            </span>
                            <StatusPill status={result.security.caa.status} />
                          </div>
                          <div className="mt-1 font-mono text-xs text-[#2A2A28]">
                            {result.security.caa.records.length > 0
                              ? result.security.caa.records.map((r, i) => <div key={i}>{r}</div>)
                              : 'No CAA rules set'}
                          </div>
                        </div>
                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold uppercase">HSTS Header</span>
                            <StatusPill status={result.security.hsts.status} />
                          </div>
                          <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                            {result.security.hsts.header ?? 'Not enabled'}
                          </div>
                        </div>
                        <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold uppercase">MTA-STS</span>
                            <StatusPill status={result.security.mtaSts.status} />
                          </div>
                          <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                            {result.security.mtaSts.record ?? 'Not configured'}
                          </div>
                        </div>
                      </div>
                    )}

                    {techTab === 'rdap' && (
                      <div className="space-y-3">
                        <div className="space-y-1.5 border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs">
                          <div>
                            <span className="text-[#52524E]">REGISTRAR:</span>{' '}
                            <strong>{result.rdap.registrar ?? 'Unavailable'}</strong>
                          </div>
                          <div>
                            <span className="text-[#52524E]">REGISTERED ON:</span>{' '}
                            {result.rdap.createdAt
                              ? result.rdap.createdAt.slice(0, 10)
                              : 'Unavailable'}
                            {result.rdap.ageYears !== null
                              ? ` (${result.rdap.ageYears} years old)`
                              : ''}
                          </div>
                          <div>
                            <span className="text-[#52524E]">EXPIRES ON:</span>{' '}
                            {result.rdap.expiresAt
                              ? result.rdap.expiresAt.slice(0, 10)
                              : 'Unavailable'}
                            {result.rdap.daysUntilExpiry !== null
                              ? ` (${result.rdap.daysUntilExpiry} days remaining)`
                              : ''}
                          </div>
                          <div>
                            <span className="text-[#52524E]">LAST UPDATED:</span>{' '}
                            {result.rdap.updatedAt
                              ? result.rdap.updatedAt.slice(0, 10)
                              : 'Unavailable'}
                          </div>
                        </div>

                        {result.rdap.eppStatus.length > 0 && (
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                              Domain Lock &amp; Transfer Status
                            </div>
                            <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px]">
                              {result.rdap.eppStatus.map((code) => (
                                <span
                                  key={code}
                                  className="border border-[#111111] bg-white px-2 py-0.5"
                                >
                                  {code}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    {techTab === 'redirect' && (
                      <div className="space-y-3">
                        <div className="grid gap-2.5 font-mono text-xs sm:grid-cols-3">
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="text-[10px] text-[#52524E]">REDIRECT STEPS</div>
                            <div className="mt-1 text-base font-bold">
                              {result.redirect.hopCount}
                            </div>
                          </div>
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="text-[10px] text-[#52524E]">USES HTTPS</div>
                            <div className="mt-1 text-base font-bold">
                              {result.redirect.upgradesToHttps ? 'YES' : 'NO'}
                            </div>
                          </div>
                          <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                            <div className="text-[10px] text-[#52524E]">FINAL STATUS</div>
                            <div className="mt-1 text-base font-bold">
                              {result.redirect.finalStatusCode ?? 'N/A'}
                            </div>
                          </div>
                        </div>

                        <div className="space-y-2">
                          {result.redirect.hops.map((hop, idx) => (
                            <div
                              key={`${hop.url}-${idx}`}
                              className="border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span
                                  className={`border border-[#111111] px-1.5 py-0.5 font-bold ${
                                    hop.statusCode >= 200 && hop.statusCode < 300
                                      ? 'bg-[#B7F52A] dark:bg-[#2EE59D] dark:text-[#061811]'
                                      : hop.statusCode >= 300 && hop.statusCode < 400
                                        ? 'bg-[#FFD026] dark:bg-[#FBBF24] dark:text-[#111111]'
                                        : 'bg-[#FF4D4D] text-white'
                                  }`}
                                >
                                  HTTP {hop.statusCode}
                                </span>
                                <span className="text-[#52524E]">{hop.durationMs}ms</span>
                              </div>
                              <div className="mt-1.5 break-all font-semibold">{hop.url}</div>
                              {hop.location && (
                                <div className="mt-1 break-all text-[#52524E]">
                                  Redirects to &rarr; {hop.location}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {techTab === 'json' && (
                      <div className="space-y-2.5">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-xs font-semibold text-[#52524E]">
                            Complete raw report payload
                          </span>
                          <button
                            type="button"
                            onClick={handleCopyRawJson}
                            className="brutal-btn brutal-btn-secondary h-8 px-2.5 font-mono text-xs"
                          >
                            {copiedJson ? (
                              <>
                                <Check className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>COPIED</span>
                              </>
                            ) : (
                              <>
                                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>COPY JSON</span>
                              </>
                            )}
                          </button>
                        </div>
                        <pre className="overflow-x-auto border-2 border-[#111111] bg-[#111111] p-3.5 font-mono text-[11px] leading-relaxed text-[#B7F52A]">
                          {JSON.stringify(result, null, 2)}
                        </pre>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </section>
          </div>
        </div>
      </div>
    </div>
  );

  return createPortal(modalContent, document.body);
});
