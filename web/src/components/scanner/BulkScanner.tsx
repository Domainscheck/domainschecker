import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  ExternalLink,
  Loader2,
  Play,
  RotateCcw,
  Square,
  Terminal,
} from 'lucide-react';
import type {
  CheckStatus,
  DiagnosticFocus,
  DomainDiagnosticResult,
  StreamEvent,
} from '../../types/diagnostics';
import { buildMarkdownReport, downloadCsvReport } from './exporters';
import { ResultDrawer } from './ResultDrawer';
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

const DEFAULT_SAMPLES = ['cloudflare.com', 'github.com', 'example.com'];

const FOCUS_TABS: ReadonlyArray<{ id: DiagnosticFocus; label: string }> = [
  { id: 'overview', label: '6-Module Overview' },
  { id: 'dns', label: 'DNS & MX' },
  { id: 'ssl', label: 'SSL / Ciphers' },
  { id: 'email', label: 'SPF & DMARC' },
  { id: 'rdns', label: 'Reverse DNS' },
  { id: 'redirect', label: 'Redirects' },
];

function focusToDrawerTab(
  focus: DiagnosticFocus
): 'dns' | 'email' | 'ssl' | 'security' | 'rdap' | 'redirect' {
  switch (focus) {
    case 'ssl':
      return 'ssl';
    case 'email':
      return 'email';
    case 'redirect':
      return 'redirect';
    case 'dns':
    case 'rdns':
    default:
      return 'dns';
  }
}

function countInputDomains(raw: string): number {
  const tokens = raw
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  return new Set(tokens.map((t) => t.toLowerCase())).size;
}

export default function BulkScanner({
  defaultFocus = 'overview',
  apiBaseUrl,
  waitlistWebhookUrl,
  turnstileSiteKey,
  placeholder = 'Paste up to 25 domains (one per line or comma-separated)\nexample.com\ncloudflare.com\ngithub.com',
  sampleDomains = DEFAULT_SAMPLES,
  ctaLabel = 'RUN BULK DIAGNOSTICS',
}: BulkScannerProps) {
  const resolvedApiBase = (
    apiBaseUrl ??
    (import.meta.env.PUBLIC_API_URL as string | undefined) ??
    'http://localhost:8787'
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
  const [selectedResult, setSelectedResult] = useState<DomainDiagnosticResult | null>(null);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const coldStartTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const turnstileContainerRef = useRef<HTMLDivElement | null>(null);
  const turnstileWidgetIdRef = useRef<string | null>(null);

  // Explicitly mount Cloudflare Turnstile widget when PUBLIC_TURNSTILE_SITE_KEY is configured
  useEffect(() => {
    if (!resolvedSiteKey || !turnstileContainerRef.current) return;

    let cancelled = false;
    const renderWidget = () => {
      if (cancelled || !window.turnstile || !turnstileContainerRef.current) return;
      if (turnstileWidgetIdRef.current) return;
      turnstileWidgetIdRef.current = window.turnstile.render(turnstileContainerRef.current, {
        sitekey: resolvedSiteKey,
        action: 'bulk_scan',
        theme: 'light',
        callback: (token: string) => setTurnstileToken(token),
        'expired-callback': () => setTurnstileToken(null),
        'error-callback': () => setTurnstileToken(null),
      });
    };

    if (window.turnstile) {
      renderWidget();
    } else {
      const existing = document.querySelector<HTMLScriptElement>(
        'script[src*="challenges.cloudflare.com/turnstile/v0/api.js"]'
      );
      if (existing) {
        existing.addEventListener('load', renderWidget, { once: true });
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

  // Hydrate ?domains= query parameter on client load if present
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('domains');
    if (q && q.trim()) {
      const normalized = q
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
        .join('\n');
      if (normalized) {
        setInput(normalized);
      }
    }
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

  const filteredResults = useMemo(() => {
    if (statusFilter === 'ALL') return results;
    return results.filter((r) => r.overallStatus === statusFilter);
  }, [results, statusFilter]);

  async function startScan(customInput?: string) {
    const payloadText = (customInput ?? input).trim();
    if (!payloadText) {
      setErrorBanner('Paste at least one public domain name to run diagnostics.');
      return;
    }

    if (resolvedSiteKey && !turnstileToken) {
      setErrorBanner('Complete the Cloudflare Turnstile verification check before scanning.');
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setScanning(true);
    setColdStartNotice(false);
    setErrorBanner(null);
    setResults([]);
    setInvalidEntries([]);
    setTruncatedCount(0);
    setTotalExpected(0);
    setScanDurationMs(null);
    setStatusFilter('ALL');

    // Cold-start transparency banner if first byte takes > 3 seconds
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
        let errMessage = `Diagnostic API returned HTTP ${response.status}`;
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
        throw new Error('Streaming response body unavailable in this browser.');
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
        setErrorBanner('Scan cancelled by user.');
      } else {
        const msg = err instanceof Error ? err.message : 'Network error';
        setErrorBanner(
          `Could not reach diagnostic engine at ${resolvedApiBase} (${msg}). Ensure the API server is running.`
        );
      }
    } finally {
      if (coldStartTimerRef.current) {
        clearTimeout(coldStartTimerRef.current);
        coldStartTimerRef.current = null;
      }
      setColdStartNotice(false);
      setScanning(false);
      // Turnstile tokens are single-use: reset widget after each submission attempt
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

  function handleStreamEvent(event: StreamEvent) {
    if (event.type === 'meta') {
      setTotalExpected(event.total);
      setInvalidEntries(event.invalid);
      setTruncatedCount(event.truncatedCount);
    } else if (event.type === 'result') {
      setResults((prev) => [...prev, event.data]);
    } else if (event.type === 'error') {
      setErrorBanner(`Worker error on ${event.domain}: ${event.message}`);
    } else if (event.type === 'done') {
      setScanDurationMs(event.durationMs);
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
      setErrorBanner('Clipboard write denied by browser permissions.');
    }
  }

  function loadSampleBatch() {
    const text = sampleDomains.join('\n');
    setInput(text);
    void startScan(text);
  }

  const progressPct =
    totalExpected > 0 ? Math.min(100, Math.round((results.length / totalExpected) * 100)) : 0;

  return (
    <div className="space-y-5">
      {/* Scanner Command Console (Above the Fold) */}
      <div className="brutal-card p-4 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-[#111111]" aria-hidden="true" />
            <label
              htmlFor="bulk-domain-input"
              className="font-mono text-xs font-bold uppercase tracking-wider text-[#111111]"
            >
              BATCH DOMAIN INPUT (MAX 25)
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`border-2 border-[#111111] px-2 py-0.5 font-mono text-xs font-semibold tabular-nums ${
                inputCount > 25 ? 'bg-[#FFD026]' : 'bg-[#F7F6F2]'
              }`}
            >
              {inputCount} / 25 DOMAINS
            </span>
            <button
              type="button"
              onClick={loadSampleBatch}
              disabled={scanning}
              className="cursor-pointer border-2 border-[#111111] bg-white px-2.5 py-0.5 font-mono text-xs font-semibold hover:bg-[#B7F52A] disabled:opacity-50"
            >
              TRY SAMPLE ({sampleDomains.length})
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
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void startScan()}
              disabled={scanning}
              className="brutal-btn brutal-btn-primary px-5 py-2.5 text-sm uppercase tracking-wide"
            >
              {scanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  STREAMING ({results.length}/{totalExpected || '...'})
                </>
              ) : (
                <>
                  <Play className="h-4 w-4 fill-current" aria-hidden="true" />
                  {ctaLabel}
                </>
              )}
            </button>

            {scanning && (
              <button
                type="button"
                onClick={() => abortRef.current?.abort()}
                className="brutal-btn brutal-btn-secondary px-3.5 py-2.5 text-xs uppercase"
              >
                <Square className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
                STOP
              </button>
            )}

            {!scanning && (input.length > 0 || results.length > 0) && (
              <button
                type="button"
                onClick={() => {
                  setInput('');
                  setResults([]);
                  setInvalidEntries([]);
                  setErrorBanner(null);
                  setScanDurationMs(null);
                }}
                className="brutal-btn brutal-btn-secondary px-3.5 py-2.5 text-xs uppercase"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                CLEAR
              </button>
            )}
          </div>

          <div className="font-mono text-[11px] text-[#52524E]">
            Press{' '}
            <kbd className="border border-[#111111] bg-white px-1.5 py-0.5 text-[#111111]">
              Ctrl/⌘
            </kbd>{' '}
            +{' '}
            <kbd className="border border-[#111111] bg-white px-1.5 py-0.5 text-[#111111]">
              Enter
            </kbd>{' '}
            to scan • 6 open-protocol checks • 0 mock data
          </div>
        </div>

        {/* Cold-Start Transparency Banner */}
        {coldStartNotice && (
          <div
            role="status"
            className="mt-4 flex items-center gap-3 border-2 border-[#111111] bg-[#FFD026] p-3 font-mono text-xs font-bold text-[#111111] shadow-[2px_2px_0px_#111111]"
          >
            <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
            <span>WAKING DIAGNOSTIC ENGINE (~30–50s ON COLD START)...</span>
          </div>
        )}

        {/* Progress Bar */}
        {scanning && totalExpected > 0 && (
          <div className="mt-4">
            <div className="flex justify-between font-mono text-[11px] font-semibold">
              <span>STREAMING NDJSON DIAGNOSTICS</span>
              <span className="tabular-nums">
                {results.length} / {totalExpected} ({progressPct}%)
              </span>
            </div>
            <div className="mt-1 h-3 w-full border-2 border-[#111111] bg-[#F7F6F2]">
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
                Hard cap applied: skipped <strong>{truncatedCount}</strong> extra domain(s) beyond
                the 25-domain batch limit.
              </div>
            )}
            {invalidEntries.length > 0 && (
              <div className="mt-1">
                Rejected {invalidEntries.length} invalid input(s):{' '}
                {invalidEntries
                  .slice(0, 5)
                  .map((e) => `${e.input} (${e.reason})`)
                  .join(' • ')}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Streamed Results Table + Exports */}
      {results.length > 0 && (
        <div className="brutal-card overflow-hidden">
          {/* Toolbar */}
          <div className="flex flex-col gap-3 border-b-2 border-[#111111] bg-[#F7F6F2] p-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap items-center gap-1.5">
              {FOCUS_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFocus(tab.id)}
                  className={`cursor-pointer border-2 border-[#111111] px-2.5 py-1 font-mono text-xs font-semibold ${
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
                onClick={() => downloadCsvReport(results)}
                className="brutal-btn brutal-btn-secondary px-3 py-1.5 font-mono text-xs"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                EXPORT CSV
              </button>
              <button
                type="button"
                onClick={handleCopyMarkdown}
                className="brutal-btn brutal-btn-primary px-3 py-1.5 font-mono text-xs"
              >
                {copiedMarkdown ? (
                  <>
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    COPIED REPORT
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    COPY MARKDOWN / SLACK
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Summary Filter Strip */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#111111] bg-white px-4 py-2.5 font-mono text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  ['ALL', `ALL (${results.length})`],
                  ['PASS', `PASS (${summary.pass})`],
                  ['WARN', `WARN (${summary.warn})`],
                  ['FAIL', `FAIL (${summary.fail})`],
                  ['UNAVAILABLE', `N/A (${summary.unavailable})`],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setStatusFilter(key)}
                  className={`cursor-pointer border-2 border-[#111111] px-2 py-0.5 text-[11px] font-semibold ${
                    statusFilter === key ? 'bg-[#B7F52A] text-[#111111]' : 'bg-[#F7F6F2]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="text-[11px] text-[#52524E]">
              {scanDurationMs !== null
                ? `Completed in ${(scanDurationMs / 1000).toFixed(2)}s • Click any row to inspect`
                : 'Click any row for raw DNS / SPF / SSL / Redirect drawer'}
            </div>
          </div>

          {/* Responsive Table */}
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b-2 border-[#111111] bg-[#111111] font-mono text-[11px] uppercase tracking-wider text-[#F7F6F2]">
                  <th className="px-4 py-3">Domain</th>
                  <th className="px-3 py-3">Overall</th>
                  {focus === 'overview' && (
                    <>
                      <th className="px-3 py-3">DNS / Mail</th>
                      <th className="px-3 py-3">SPF / DMARC</th>
                      <th className="px-3 py-3">SSL / TLS</th>
                      <th className="px-3 py-3">Security</th>
                      <th className="px-3 py-3">Expiry</th>
                      <th className="px-3 py-3">Redirects</th>
                    </>
                  )}
                  {focus === 'dns' && (
                    <>
                      <th className="px-3 py-3">A Record</th>
                      <th className="px-3 py-3">Mail Provider / MX</th>
                      <th className="px-3 py-3">Nameservers</th>
                      <th className="px-3 py-3">PTR Status</th>
                    </>
                  )}
                  {focus === 'ssl' && (
                    <>
                      <th className="px-3 py-3">SSL Status</th>
                      <th className="px-3 py-3">Days Left</th>
                      <th className="px-3 py-3">TLS / Cipher</th>
                      <th className="px-3 py-3">Chain / Error</th>
                    </>
                  )}
                  {focus === 'email' && (
                    <>
                      <th className="px-3 py-3">SPF Lookups</th>
                      <th className="px-3 py-3">SPF Policy</th>
                      <th className="px-3 py-3">DMARC Policy</th>
                      <th className="px-3 py-3">DKIM</th>
                    </>
                  )}
                  {focus === 'rdns' && (
                    <>
                      <th className="px-3 py-3">Resolved A IP(s)</th>
                      <th className="px-3 py-3">PTR Hostname(s)</th>
                      <th className="px-3 py-3">PTR Status</th>
                    </>
                  )}
                  {focus === 'redirect' && (
                    <>
                      <th className="px-3 py-3">Status</th>
                      <th className="px-3 py-3">Hops</th>
                      <th className="px-3 py-3">HTTPS Upgrade</th>
                      <th className="px-3 py-3">Final Destination</th>
                    </>
                  )}
                  <th className="px-3 py-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y-2 divide-[#111111]/15 font-mono text-xs">
                {filteredResults.map((row) => (
                  <tr
                    key={row.domain}
                    onClick={() => setSelectedResult(row)}
                    className="cursor-pointer bg-white transition-colors hover:bg-[#B7F52A]/15"
                  >
                    <td className="px-4 py-3 font-semibold text-[#111111]">
                      <div>{row.domain}</div>
                      <div className="text-[10px] font-normal text-[#52524E]">
                        {row.durationMs}ms {row.cached ? '• CACHED' : ''}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <StatusPill
                        status={row.overallStatus}
                        label={`${row.overallStatus} ${row.score}`}
                      />
                    </td>

                    {focus === 'overview' && (
                      <>
                        <td className="px-3 py-3">
                          <StatusPill status={row.dns.status} />
                          <div className="mt-1 text-[11px] text-[#52524E]">
                            {row.dns.mailProvider ?? row.dns.a[0] ?? 'No A record'}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <StatusPill status={row.emailAuth.status} />
                          <div className="mt-1 text-[11px] text-[#52524E]">
                            SPF {row.emailAuth.spf.lookupCount}/10 • p={row.emailAuth.dmarc.policy}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <StatusPill status={row.ssl.status} />
                          <div className="mt-1 text-[11px] text-[#52524E]">
                            {row.ssl.daysRemaining !== null
                              ? `${row.ssl.daysRemaining}d • ${row.ssl.protocol ?? ''}`
                              : (row.ssl.errorCode ?? 'Unavailable')}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <StatusPill status={row.security.status} />
                          <div className="mt-1 text-[11px] text-[#52524E]">
                            {row.security.threatIntel.listed
                              ? `LISTED: ${row.security.threatIntel.sources.join(',')}`
                              : `${row.security.dnssec.hasDsRecord ? 'DNSSEC' : 'No-DS'} • ${row.security.hsts.present ? 'HSTS' : 'No-HSTS'}`}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <StatusPill status={row.rdap.status} />
                          <div className="mt-1 text-[11px] text-[#52524E]">
                            {row.rdap.daysUntilExpiry !== null
                              ? `${row.rdap.daysUntilExpiry}d left`
                              : 'Unavailable'}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <StatusPill status={row.redirect.status} />
                          <div className="mt-1 text-[11px] text-[#52524E]">
                            {row.redirect.loopDetected
                              ? 'LOOP'
                              : `${row.redirect.hopCount}h → ${row.redirect.finalStatusCode ?? 'ERR'}`}
                          </div>
                        </td>
                      </>
                    )}

                    {focus === 'dns' && (
                      <>
                        <td className="px-3 py-3">
                          <div>{row.dns.a[0] ?? 'None'}</div>
                          {row.dns.a.length > 1 && (
                            <div className="text-[10px] text-[#52524E]">
                              +{row.dns.a.length - 1} more
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-3">
                          <div className="font-semibold">
                            {row.dns.mailProvider ?? (row.dns.mx.length > 0 ? 'Custom MX' : 'No MX')}
                          </div>
                          <div className="max-w-[200px] truncate text-[10px] text-[#52524E]">
                            {row.dns.mx[0]?.exchange ?? '—'}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <div className="max-w-[180px] truncate">{row.dns.ns[0] ?? 'None'}</div>
                          <div className="text-[10px] text-[#52524E]">{row.dns.ns.length} NS</div>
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
                        <td className="px-3 py-3 font-semibold tabular-nums">
                          {row.ssl.daysRemaining !== null ? `${row.ssl.daysRemaining}d` : '—'}
                        </td>
                        <td className="px-3 py-3">
                          <div>{row.ssl.protocol ?? 'N/A'}</div>
                          <div className="max-w-[210px] truncate text-[10px] text-[#52524E]">
                            {row.ssl.cipherName ?? '—'}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          {row.ssl.errorCode ? (
                            <span className="font-semibold text-[#FF4D4D]">
                              {row.ssl.errorCode}
                            </span>
                          ) : (
                            <span>
                              {row.ssl.chainValid ? 'Chain OK' : 'Broken'} ({row.ssl.chainLength})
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
                        <td className="px-3 py-3">
                          {row.emailAuth.spf.loopDetected
                            ? 'LOOP DETECTED'
                            : row.emailAuth.spf.allQualifier}
                        </td>
                        <td className="px-3 py-3">
                          <StatusPill
                            status={row.emailAuth.dmarc.status}
                            label={`p=${row.emailAuth.dmarc.policy}`}
                          />
                        </td>
                        <td className="px-3 py-3 text-[11px] text-[#52524E]">
                          INFO: {row.emailAuth.dkim.note}
                        </td>
                      </>
                    )}

                    {focus === 'rdns' && (
                      <>
                        <td className="px-3 py-3">
                          {row.dns.ptr.length > 0
                            ? row.dns.ptr.map((p) => p.ip).join(', ')
                            : 'No A IPs'}
                        </td>
                        <td className="max-w-[260px] truncate px-3 py-3">
                          {row.dns.ptr
                            .flatMap((p) => p.hostnames)
                            .join(', ') || 'No PTR record'}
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
                        <td className="px-3 py-3 tabular-nums">
                          {row.redirect.loopDetected ? 'LOOP' : `${row.redirect.hopCount} hop(s)`}
                        </td>
                        <td className="px-3 py-3">
                          {row.redirect.upgradesToHttps ? 'YES (HTTPS)' : 'NO (HTTP)'}
                        </td>
                        <td className="max-w-[240px] truncate px-3 py-3 text-[11px]">
                          {row.redirect.finalUrl ?? row.redirect.error ?? 'Unavailable'}
                        </td>
                      </>
                    )}

                    <td className="px-3 py-3 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedResult(row);
                        }}
                        className="inline-flex cursor-pointer items-center gap-1 border-2 border-[#111111] bg-[#F7F6F2] px-2 py-1 text-[11px] font-semibold hover:bg-[#B7F52A]"
                      >
                        OPEN <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Phase 1 Demand Validation Waitlist CTA Bar */}
      <WaitlistBar webhookUrl={resolvedWebhook} source={`scanner-${defaultFocus}`} compact />

      {/* Slide-over Technical Inspection Drawer */}
      <ResultDrawer
        result={selectedResult}
        initialTab={focusToDrawerTab(focus)}
        onClose={() => setSelectedResult(null)}
      />
    </div>
  );
}
