import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type SyntheticEvent } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  ExternalLink,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { DnsThreatFiltersResult, SafeBrowsingResult } from '../../types/diagnostics';

interface SafeBrowsingCheckerProps {
  apiBaseUrl?: string;
}

interface SafeBrowsingApiPayload {
  domain: string;
  verdict: 'clean' | 'flagged' | 'unavailable';
  summary: string;
  safeBrowsing: SafeBrowsingResult;
  dnsThreatFilters: DnsThreatFiltersResult;
  threatIntel: {
    status: 'clean' | 'flagged' | 'unavailable';
    listed: boolean;
    sources: string[];
    feedsChecked: string[];
    note: string;
  };
  checkedAt: string;
}

interface RowState {
  domain: string;
  loading: boolean;
  error: string | null;
  data: SafeBrowsingApiPayload | null;
}

const MAX_DOMAINS = 25;
const CONCURRENCY = 4;

function parseDomainList(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\r\n,;\s]+/)) {
    let cleaned = part.trim().toLowerCase();
    if (!cleaned) continue;
    cleaned = cleaned.replace(/^https?:\/\//, '');
    cleaned = cleaned.split(/[/?#]/)[0] ?? '';
    cleaned = cleaned.replace(/:\d+$/, '');
    cleaned = cleaned.replace(/^www\./, '');
    cleaned = cleaned.replace(/\.+$/, '');
    if (!cleaned || !cleaned.includes('.')) continue;
    if (seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
    if (out.length >= MAX_DOMAINS) break;
  }
  return out;
}

function csvEscape(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

function statusPillClass(status: 'clean' | 'flagged' | 'blocked' | 'unavailable' | 'not_applicable'): string {
  if (status === 'flagged' || status === 'blocked') return 'status-FAIL';
  if (status === 'clean') return 'status-PASS';
  return 'status-UNAVAILABLE';
}

function formatProviderLabel(status: 'clean' | 'flagged' | 'blocked' | 'unavailable' | 'not_applicable'): string {
  if (status === 'flagged') return 'FLAGGED';
  if (status === 'blocked') return 'BLOCKED';
  if (status === 'clean') return 'CLEAN';
  if (status === 'not_applicable') return 'N/A';
  return 'UNAVAILABLE';
}

export default function SafeBrowsingChecker({ apiBaseUrl }: SafeBrowsingCheckerProps) {
  const rawApiBase = apiBaseUrl ?? (import.meta.env.PUBLIC_API_URL as string | undefined);
  const resolvedApiBase = (
    rawApiBase !== undefined ? rawApiBase : import.meta.env.DEV ? 'http://localhost:8787' : ''
  ).replace(/\/+$/, '');

  const [input, setInput] = useState('');
  const [rows, setRows] = useState<RowState[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [coldStartNotice, setColdStartNotice] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const coldStartRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const runCheck = useCallback(
    async (raw: string) => {
      const domains = parseDomainList(raw);
      if (domains.length === 0) {
        setError('Enter one or more valid domains (for example, example.com).');
        return;
      }

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setError(null);
      setRunning(true);
      setColdStartNotice(false);
      setRows(domains.map((domain) => ({ domain, loading: true, error: null, data: null })));

      if (coldStartRef.current) clearTimeout(coldStartRef.current);
      coldStartRef.current = setTimeout(() => {
        setColdStartNotice(true);
      }, 3_000);

      let cursor = 0;
      const worker = async () => {
        while (cursor < domains.length && !controller.signal.aborted) {
          const idx = cursor++;
          const domain = domains[idx]!;
          try {
            const res = await fetch(
              `${resolvedApiBase}/api/v1/safe-browsing?domain=${encodeURIComponent(domain)}`,
              { method: 'GET', signal: controller.signal }
            );

            if (coldStartRef.current) {
              clearTimeout(coldStartRef.current);
              coldStartRef.current = null;
            }
            setColdStartNotice(false);

            if (!res.ok) {
              let msg = `Check failed (HTTP ${res.status}).`;
              try {
                const payload = (await res.json()) as { message?: string };
                if (payload.message) msg = payload.message;
              } catch {
                // keep default message
              }
              setRows((prev) =>
                prev.map((r) => (r.domain === domain ? { ...r, loading: false, error: msg } : r))
              );
              continue;
            }

            const data = (await res.json()) as SafeBrowsingApiPayload;
            setRows((prev) =>
              prev.map((r) => (r.domain === domain ? { ...r, loading: false, data } : r))
            );
          } catch (err) {
            if (err instanceof DOMException && err.name === 'AbortError') return;
            setRows((prev) =>
              prev.map((r) =>
                r.domain === domain
                  ? { ...r, loading: false, error: 'Could not reach server. Try again.' }
                  : r
              )
            );
          }
        }
      };

      const pool = Array.from({ length: Math.min(CONCURRENCY, domains.length) }, () => worker());
      await Promise.all(pool);

      if (coldStartRef.current) {
        clearTimeout(coldStartRef.current);
        coldStartRef.current = null;
      }
      setColdStartNotice(false);
      setRunning(false);
    },
    [resolvedApiBase]
  );

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    const preset = params.get('domain') ?? params.get('domains') ?? params.get('query');
    if (preset && preset.trim()) {
      setInput(preset.trim());
      void runCheck(preset.trim());
    }
    return () => {
      abortRef.current?.abort();
      if (coldStartRef.current) clearTimeout(coldStartRef.current);
    };
  }, [runCheck]);

  const handleSubmit = (e: SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    void runCheck(input);
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      void runCheck(input);
    }
  };

  const completedRows = useMemo(() => rows.filter((r) => r.data !== null), [rows]);

  const summaryCounts = useMemo(() => {
    let flagged = 0;
    let clean = 0;
    let unavailable = 0;
    for (const r of completedRows) {
      if (r.data?.verdict === 'flagged') flagged++;
      else if (r.data?.verdict === 'clean') clean++;
      else unavailable++;
    }
    return { flagged, clean, unavailable };
  }, [completedRows]);

  const handleExportCsv = () => {
    if (completedRows.length === 0) return;
    const headers = [
      'domain',
      'verdict',
      'google_safe_browsing',
      'google_threats',
      'cloudflare_security_1112',
      'quad9_9999',
      'urlhaus_openphish',
      'transparency_report_url',
      'checked_at',
    ];
    const lines = completedRows.map((r) => {
      const d = r.data!;
      const cf = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Cloudflare'))?.status ?? 'unavailable';
      const q9 = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Quad9'))?.status ?? 'unavailable';
      return [
        d.domain,
        d.verdict.toUpperCase(),
        d.safeBrowsing.status.toUpperCase(),
        d.safeBrowsing.threats.join('|'),
        cf.toUpperCase(),
        q9.toUpperCase(),
        d.threatIntel.listed ? d.threatIntel.sources.join('|') : d.threatIntel.status.toUpperCase(),
        d.safeBrowsing.transparencyReportUrl,
        d.checkedAt,
      ]
        .map(csvEscape)
        .join(',');
    });
    const csv = [headers.join(','), ...lines].join('\r\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `safe-browsing-report-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCopyMarkdown = async () => {
    if (completedRows.length === 0) return;
    const lines = [
      `### Safe Browsing & Reputation Report (${completedRows.length} domains)`,
      '',
      '| Domain | Verdict | Google Safe Browsing | Cloudflare 1.1.1.2 | Quad9 9.9.9.9 | URLhaus / OpenPhish |',
      '| --- | --- | --- | --- | --- | --- |',
      ...completedRows.map((r) => {
        const d = r.data!;
        const cf = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Cloudflare'))?.status ?? 'unavailable';
        const q9 = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Quad9'))?.status ?? 'unavailable';
        return `| \`${d.domain}\` | ${d.verdict.toUpperCase()} | ${d.safeBrowsing.status.toUpperCase()} | ${cf.toUpperCase()} | ${q9.toUpperCase()} | ${d.threatIntel.listed ? d.threatIntel.sources.join(', ') : d.threatIntel.status.toUpperCase()} |`;
      }),
      '',
      '_Checked via domainschecker.net_',
    ];
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="space-y-5">
      <form onSubmit={handleSubmit} noValidate className="brutal-card p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="safe-browsing-input"
            className="font-mono text-xs font-bold uppercase tracking-wider text-[#111111] dark:text-[#F5F4EF]"
          >
            Enter 1 to {MAX_DOMAINS} domains (one per line or comma-separated)
          </label>
          <span className="font-mono text-[11px] text-[#52524E]">Cmd/Ctrl + Enter to check</span>
        </div>

        <textarea
          id="safe-browsing-input"
          rows={3}
          value={input}
          onChange={(e) => {
            setInput(e.target.value);
            if (error) setError(null);
          }}
          onKeyDown={handleKeyDown}
          placeholder={'example.com\nanother-domain.io'}
          spellCheck={false}
          className="mt-2.5 w-full resize-y border-2 border-[#111111] bg-white p-3 font-mono text-sm text-[#111111] placeholder:text-[#52524E]/75 focus:outline-none dark:border-[#353530] dark:bg-[#141412] dark:text-[#F5F4EF] dark:focus:border-[#B7F52A]"
        />

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="submit"
              disabled={running}
              className="brutal-btn brutal-btn-primary h-11 px-5 text-sm disabled:opacity-60"
            >
              {running ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  <span>Checking...</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  <span>Check reputation</span>
                </>
              )}
            </button>

            {input.trim().length > 0 && (
              <button
                type="button"
                onClick={() => {
                  abortRef.current?.abort();
                  setInput('');
                  setRows([]);
                  setError(null);
                  setRunning(false);
                }}
                className="brutal-btn brutal-btn-secondary h-11 px-3.5 text-xs"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Clear</span>
              </button>
            )}
          </div>

          <span className="font-mono text-[11px] text-[#52524E]">
            Checks Google Safe Browsing (Web Risk), Cloudflare 1.1.1.2, Quad9 9.9.9.9, URLhaus, and OpenPhish.
          </span>
        </div>
      </form>

      {coldStartNotice && (
        <div className="flex items-center gap-2 border-2 border-[#111111] bg-[#FFD026] px-4 py-2.5 text-xs font-bold text-[#111111]">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
          <span>Waking up server. First check can take 30 to 50 seconds.</span>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2 border-2 border-[#111111] border-l-[6px] border-l-[#C81E1E] bg-white p-3.5 text-sm text-[#111111] dark:border-[#353530] dark:border-l-[#DC2626] dark:bg-[#1A1A18]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#C81E1E]" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {rows.length > 0 && (
        <section className="brutal-card overflow-hidden" aria-label="Safe Browsing results">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b-2 border-[#111111] bg-[#111111] px-4 py-3 text-white">
            <div className="flex flex-wrap items-center gap-3 font-mono text-xs">
              <span className="font-bold text-[#B7F52A]">
                {completedRows.length}/{rows.length} CHECKED
              </span>
              <span>{summaryCounts.clean} CLEAN</span>
              <span>{summaryCounts.flagged} FLAGGED</span>
              {summaryCounts.unavailable > 0 && <span>{summaryCounts.unavailable} UNAVAILABLE</span>}
            </div>

            {completedRows.length > 0 && (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleExportCsv}
                  className="inline-flex cursor-pointer items-center gap-1.5 border border-[#B7F52A] bg-transparent px-2.5 py-1 font-mono text-[11px] font-bold text-[#B7F52A] hover:bg-[#B7F52A] hover:text-[#111111]"
                >
                  <Download className="h-3 w-3" aria-hidden="true" />
                  <span>Export CSV</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleCopyMarkdown()}
                  className="inline-flex cursor-pointer items-center gap-1.5 border border-white/40 bg-transparent px-2.5 py-1 font-mono text-[11px] font-bold text-white hover:bg-white hover:text-[#111111]"
                >
                  {copied ? <Check className="h-3 w-3" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
                  <span>{copied ? 'Copied' : 'Copy Markdown'}</span>
                </button>
              </div>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[780px] border-collapse text-left font-mono text-xs">
              <thead>
                <tr className="border-b-2 border-[#111111] bg-[#F7F6F2] text-[10px] uppercase tracking-wider text-[#52524E] dark:border-[#353530] dark:bg-[#232320]">
                  <th className="px-3.5 py-2.5">Domain</th>
                  <th className="px-3.5 py-2.5">Verdict</th>
                  <th className="px-3.5 py-2.5">Google Safe Browsing</th>
                  <th className="px-3.5 py-2.5">Cloudflare 1.1.1.2</th>
                  <th className="px-3.5 py-2.5">Quad9 9.9.9.9</th>
                  <th className="px-3.5 py-2.5">URLhaus / OpenPhish</th>
                  <th className="px-3.5 py-2.5">Report</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#111111]/12 dark:divide-white/10">
                {rows.map((row) => {
                  const d = row.data;
                  const cf = d?.dnsThreatFilters.providers.find((p) =>
                    p.provider.includes('Cloudflare')
                  );
                  const q9 = d?.dnsThreatFilters.providers.find((p) =>
                    p.provider.includes('Quad9')
                  );
                  return (
                    <tr key={row.domain} className="bg-white dark:bg-[#1A1A18]">
                      <td className="px-3.5 py-3 font-bold text-[#111111] dark:text-[#F5F4EF]">
                        <a
                          href={`/domain-research?domain=${encodeURIComponent(row.domain)}`}
                          className="underline decoration-[#111111]/30 underline-offset-2 hover:decoration-[#111111]"
                        >
                          {row.domain}
                        </a>
                      </td>

                      {row.loading ? (
                        <td colSpan={6} className="px-3.5 py-3 text-[#52524E]">
                          <span className="inline-flex items-center gap-1.5">
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                            <span>Checking reputation providers...</span>
                          </span>
                        </td>
                      ) : row.error || !d ? (
                        <td colSpan={6} className="px-3.5 py-3 text-[#C81E1E] dark:text-[#FCA5A5]">
                          {row.error ?? 'Unavailable'}
                        </td>
                      ) : (
                        <>
                          <td className="px-3.5 py-3">
                            <span
                              className={`brutal-badge gap-1 ${statusPillClass(d.verdict)}`}
                            >
                              {d.verdict === 'flagged' && (
                                <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                              )}
                              <span>{formatProviderLabel(d.verdict)}</span>
                            </span>
                          </td>
                          <td className="px-3.5 py-3">
                            <span className={`brutal-badge ${statusPillClass(d.safeBrowsing.status)}`}>
                              {d.safeBrowsing.status === 'flagged'
                                ? `FLAGGED (${d.safeBrowsing.threats.length})`
                                : d.safeBrowsing.status === 'clean'
                                  ? 'CLEAN'
                                  : 'VERIFY'}
                            </span>
                          </td>
                          <td className="px-3.5 py-3">
                            <span className={`brutal-badge ${statusPillClass(cf?.status ?? 'unavailable')}`}>
                              {formatProviderLabel(cf?.status ?? 'unavailable')}
                            </span>
                          </td>
                          <td className="px-3.5 py-3">
                            <span className={`brutal-badge ${statusPillClass(q9?.status ?? 'unavailable')}`}>
                              {formatProviderLabel(q9?.status ?? 'unavailable')}
                            </span>
                          </td>
                          <td className="px-3.5 py-3">
                            <span className={`brutal-badge ${statusPillClass(d.threatIntel.status)}`}>
                              {d.threatIntel.listed
                                ? d.threatIntel.sources.join(', ')
                                : formatProviderLabel(d.threatIntel.status)}
                            </span>
                          </td>
                          <td className="px-3.5 py-3">
                            <a
                              href={d.safeBrowsing.transparencyReportUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 font-semibold text-[#111111] underline underline-offset-2 hover:text-[#2A7A00] dark:text-[#B7F52A]"
                            >
                              <span>Google</span>
                              <ExternalLink className="h-3 w-3" aria-hidden="true" />
                            </a>
                          </td>
                        </>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
