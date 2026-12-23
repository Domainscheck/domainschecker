import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { ChevronLeft, ChevronRight, X } from 'lucide-react';
import { lookupKnownBrand } from '../../data/knownBrands';
import type { DomainDiagnosticResult } from '../../types/diagnostics';
import { DomainHealthReport } from './DomainHealthReport';
import { downloadCsvReport } from './exporters';
import { printAuditPdfReport } from './pdfReport';
import type { TechnicalTab } from './remediation';
import { StatusPill } from './StatusPill';

export type DrawerTab = TechnicalTab;

interface ResultDrawerProps {
  result: DomainDiagnosticResult | null;
  allResults?: readonly DomainDiagnosticResult[];
  previousResult?: DomainDiagnosticResult | null;
  isScanning?: boolean;
  initialTab?: DrawerTab;
  openTechnical?: boolean;
  onRecheck?: (domain: string) => void;
  onSelectResult?: (result: DomainDiagnosticResult) => void;
  onClose: () => void;
}

export const ResultDrawer = memo(function ResultDrawer({
  result,
  allResults = [],
  previousResult = null,
  isScanning = false,
  initialTab = 'dns',
  openTechnical = false,
  onRecheck,
  onSelectResult,
  onClose,
}: ResultDrawerProps) {
  const [mounted, setMounted] = useState(false);
  const scrollBodyRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setMounted(true);
  }, []);

  const currentIndex = useMemo(() => {
    if (!result || allResults.length === 0) return -1;
    return allResults.findIndex((r) => r.domain === result.domain);
  }, [result, allResults]);

  // Reset scroll position when switching inspected domain
  useEffect(() => {
    if (scrollBodyRef.current) {
      scrollBodyRef.current.scrollTop = 0;
    }
  }, [result?.domain]);

  // Strict body scroll lock with scrollbar compensation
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

  // Keyboard shortcuts: Escape to close, Left/Right arrows to step through multiple domains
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

  if (!mounted || !result) return null;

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
      <div className="modal-panel-enter flex h-[100dvh] w-full flex-col overflow-hidden bg-[#F7F6F2] sm:h-[92dvh] sm:max-h-[920px] sm:max-w-4xl sm:border-2 sm:border-[#111111] sm:shadow-[6px_6px_0px_#111111] dark:bg-[#111110] dark:sm:border-[#353530]">
        {/* Fixed Top Header */}
        <header className="shrink-0 border-b-2 border-[#111111] bg-[#111111] px-4 py-3 text-[#F7F6F2] sm:px-6 sm:py-3.5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2.5">
              <StatusPill status={result.overallStatus} compact />
              <h2
                id="inspection-modal-title"
                className="truncate font-mono text-base font-bold text-white sm:text-xl"
              >
                {result.domain}
              </h2>
            </div>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close domain report"
              className="inline-flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center border-2 border-[#E5E5E0]/50 bg-black text-white transition-colors hover:border-[#B7F52A] hover:bg-[#B7F52A] hover:text-[#111111]"
            >
              <X className="h-5 w-5" aria-hidden="true" />
            </button>
          </div>

          {hasMultiple && (
            <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0]/20 pt-2.5">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] uppercase tracking-wider text-[#E5E5E0]/75">
                  Domain {currentIndex + 1} of {allResults.length}
                </span>
                <label className="sr-only" htmlFor="modal-site-switcher">
                  Switch inspected domain
                </label>
                <select
                  id="modal-site-switcher"
                  value={result.domain}
                  onChange={(e) => {
                    const next = allResults.find((r) => r.domain === e.target.value);
                    if (next) onSelectResult(next);
                  }}
                  className="h-8 max-w-[190px] border border-[#E5E5E0]/40 bg-black px-2 font-mono text-xs text-white focus:border-[#B7F52A] sm:max-w-[260px]"
                >
                  {allResults.map((r) => (
                    <option key={r.domain} value={r.domain}>
                      {r.domain} (
                      {r.overallStatus === 'FAIL'
                        ? 'Critical'
                        : r.overallStatus === 'WARN'
                          ? 'Warning'
                          : r.overallStatus === 'PASS'
                            ? 'Passed'
                            : 'Incomplete'}
                      )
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

        {/* Scrollable Body — Unified 8-Section DomainHealthReport */}
        <div
          ref={scrollBodyRef}
          className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4 sm:p-6"
        >
          <DomainHealthReport
            result={result}
            previousResult={previousResult}
            isScanning={isScanning}
            onRecheck={(domain) => onRecheck?.(domain)}
            onDownloadCsv={() => downloadCsvReport([result])}
            onTogglePdf={() => printAuditPdfReport([result])}
            initialTechTab={initialTab}
            defaultTechOpen={openTechnical}
            brandContext={lookupKnownBrand(result.domain)}
            inModal
          />
        </div>
      </div>
    </div>
  );

  return createPortal(modalContent, document.body);
});
