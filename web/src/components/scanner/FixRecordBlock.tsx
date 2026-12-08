import { memo, useState, type ReactNode } from 'react';
import { Check, ClipboardCopy, Copy, Info } from 'lucide-react';
import type { DiagnosticFocus, DomainDiagnosticResult } from '../../types/diagnostics';
import { buildFixBriefMarkdown, type FixRecord } from './remediation';

export const ScopeNoticeCallout = memo(function ScopeNoticeCallout({
  title = 'Scope & Limitations',
  children,
}: {
  title?: string;
  children: ReactNode;
}) {
  return (
    <div
      role="note"
      className="mt-5 flex items-start gap-3 border-2 border-[#111111]/45 border-l-4 border-l-[#111111] bg-[#F7F6F2] px-4 py-3 text-xs leading-relaxed text-[#2A2A28] dark:border-[#353D4F] dark:border-l-[#FF8E4D] dark:bg-[#191D27] dark:text-[#E2E8F0]"
    >
      <Info
        className="mt-0.5 h-4 w-4 shrink-0 text-[#111111] dark:text-[#FF8E4D]"
        aria-hidden="true"
      />
      <div className="min-w-0">
        <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#111111] dark:text-[#F8FAFC]">
          {title}
        </div>
        <p className="mt-1 text-xs leading-relaxed text-[#2A2A28] dark:text-[#CBD5E1]">
          {children}
        </p>
      </div>
    </div>
  );
});

export const FixRecordBlock = memo(function FixRecordBlock({
  fixRecord,
}: {
  fixRecord: FixRecord;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    const text = fixRecord.value;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <div className="mt-2.5 border-2 border-[#111111] bg-[#111111] text-[#F7F6F2] dark:border-[#2C3240] dark:bg-[#0B0D12]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/12 px-3 py-2">
        <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-wider">
          <span className="font-bold text-[#B7F52A]">{fixRecord.type}</span>
          <span className="text-[#E5E5E0]/75">HOST: {fixRecord.host}</span>
          {fixRecord.isTemplate && (
            <span className="border border-[#FFD026]/70 bg-[#FFD026]/15 px-1.5 py-0.5 font-bold text-[#FFD026]">
              TEMPLATE — CUSTOMIZE
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={() => void handleCopy()}
          aria-label={`Copy ${fixRecord.type} fix value for ${fixRecord.host}`}
          className="inline-flex h-7 cursor-pointer items-center gap-1.5 border border-white/25 bg-white/5 px-2.5 font-mono text-[10px] font-bold uppercase text-white transition-colors hover:border-[#B7F52A] hover:text-[#B7F52A] dark:hover:border-[#FF7A2F] dark:hover:text-[#FF8E4D]"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3 shrink-0" aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto px-3 py-2.5 font-mono text-xs leading-relaxed text-[#F3F5F8]">
        <code>{fixRecord.value}</code>
      </pre>
      {fixRecord.note && (
        <div className="border-t border-white/10 px-3 py-2 font-mono text-[11px] leading-snug text-[#CBD5E1]">
          {fixRecord.note}
        </div>
      )}
    </div>
  );
});

export const CopyFixBriefButton = memo(function CopyFixBriefButton({
  result,
  focus,
}: {
  result: DomainDiagnosticResult;
  focus: DiagnosticFocus;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopyBrief() {
    try {
      await navigator.clipboard.writeText(buildFixBriefMarkdown(result, focus));
      setCopied(true);
      setTimeout(() => setCopied(false), 2200);
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <button
      type="button"
      onClick={() => void handleCopyBrief()}
      aria-label={`Copy Markdown fix brief for ${result.domain}`}
      className="brutal-btn brutal-btn-secondary h-10 px-3.5 font-mono text-xs uppercase tracking-wide"
    >
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>COPIED BRIEF</span>
        </>
      ) : (
        <>
          <ClipboardCopy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>COPY FIX BRIEF (DEV / AI)</span>
        </>
      )}
    </button>
  );
});
