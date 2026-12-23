import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type SyntheticEvent } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Check,
  Copy,
  Download,
  ExternalLink,
  Loader2,
  RefreshCw,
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
  virusTotalUrl?: string;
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

interface EngineCardItem {
  name: string;
  category: string;
  status: 'clean' | 'flagged' | 'blocked' | 'unavailable' | 'not_applicable';
  note: string;
  href?: string;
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
  if (status === 'not_applicable') return 'NO SITE';
  return 'VERIFY';
}

function buildEngineCards(d: SafeBrowsingApiPayload): EngineCardItem[] {
  const cf = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Cloudflare'));
  const q9 = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Quad9'));
  const ag = d.dnsThreatFilters.providers.find((p) => p.provider.includes('AdGuard'));

  const feedCard = (feedName: string, category: string): EngineCardItem => {
    const isChecked = d.threatIntel.feedsChecked.includes(feedName);
    const isHit = d.threatIntel.sources.includes(feedName);
    if (isHit) {
      return {
        name: feedName,
        category,
        status: 'flagged',
        note: `Domain matched an active entry on ${feedName}.`,
      };
    }
    if (isChecked) {
      return {
        name: feedName,
        category,
        status: 'clean',
        note: `Not listed on the current ${feedName} feed.`,
      };
    }
    return {
      name: feedName,
      category,
      status: 'unavailable',
      note: `${feedName} feed is not currently loaded on this server.`,
    };
  };

  return [
    {
      name: 'Google Safe Browsing',
      category: 'Browser Warnings (Web Risk)',
      status: d.safeBrowsing.status,
      note:
        d.safeBrowsing.status === 'flagged'
          ? d.safeBrowsing.note
          : d.safeBrowsing.status === 'clean'
            ? 'No active malware or phishing flags returned.'
            : 'Open Google Transparency Report directly to verify.',
      href: d.safeBrowsing.transparencyReportUrl,
    },
    {
      name: 'Cloudflare Security (1.1.1.2)',
      category: 'DNS Malware & Phishing Filter',
      status: cf?.status ?? 'unavailable',
      note: cf?.note ?? 'Did not respond in time.',
    },
    {
      name: 'Quad9 (9.9.9.9)',
      category: 'DNS Threat Intelligence Filter',
      status: q9?.status ?? 'unavailable',
      note: q9?.note ?? 'Did not respond in time.',
    },
    {
      name: 'AdGuard Security DNS',
      category: 'DNS Threat Filter',
      status: ag?.status ?? 'unavailable',
      note: ag?.note ?? 'Did not respond in time.',
    },
    feedCard('Phishing Army', 'Community Phishing Blocklist'),
    feedCard('OpenPhish', 'Live Phishing URL Feed'),
    feedCard('URLhaus', 'Malware Distribution Feed'),
  ];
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
  const cacheRef = useRef<Map<string, { data: SafeBrowsingApiPayload; cachedAt: number }>>(new Map());
  const CLIENT_CACHE_TTL_MS = 10 * 60 * 1000;

  const runCheck = useCallback(
    async (raw: string, opts?: { force?: boolean }) => {
      const domains = parseDomainList(raw);
      if (domains.length === 0) {
        setError('Enter one or more valid domains (for example, example.com).');
        return;
      }

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setError(null);
      setColdStartNotice(false);

      const now = Date.now();
      const initialRows: RowState[] = domains.map((domain) => {
        const hit = !opts?.force ? cacheRef.current.get(domain) : undefined;
        if (hit && now - hit.cachedAt < CLIENT_CACHE_TTL_MS) {
          return { domain, loading: false, error: null, data: hit.data };
        }
        return { domain, loading: true, error: null, data: null };
      });
      setRows(initialRows);

      const pendingDomains = initialRows.filter((r) => r.loading).map((r) => r.domain);
      if (pendingDomains.length === 0) {
        setRunning(false);
        return;
      }

      setRunning(true);

      if (coldStartRef.current) clearTimeout(coldStartRef.current);
      coldStartRef.current = setTimeout(() => {
        setColdStartNotice(true);
      }, 3_000);

      let cursor = 0;
      const worker = async () => {
        while (cursor < pendingDomains.length && !controller.signal.aborted) {
          const idx = cursor++;
          const domain = pendingDomains[idx]!;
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
            cacheRef.current.set(domain, { data, cachedAt: Date.now() });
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

      const pool = Array.from({ length: Math.min(CONCURRENCY, pendingDomains.length) }, () => worker());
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
      'adguard_security_dns',
      'threat_feeds',
      'transparency_report_url',
      'virustotal_url',
      'checked_at',
    ];
    const lines = completedRows.map((r) => {
      const d = r.data!;
      const cf = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Cloudflare'))?.status ?? 'unavailable';
      const q9 = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Quad9'))?.status ?? 'unavailable';
      const ag = d.dnsThreatFilters.providers.find((p) => p.provider.includes('AdGuard'))?.status ?? 'unavailable';
      const vtUrl = d.virusTotalUrl ?? `https://www.virustotal.com/gui/domain/${encodeURIComponent(d.domain)}`;
      return [
        d.domain,
        d.verdict.toUpperCase(),
        d.safeBrowsing.status.toUpperCase(),
        d.safeBrowsing.threats.join('|'),
        cf.toUpperCase(),
        q9.toUpperCase(),
        ag.toUpperCase(),
        d.threatIntel.listed ? d.threatIntel.sources.join('|') : d.threatIntel.status.toUpperCase(),
        d.safeBrowsing.transparencyReportUrl,
        vtUrl,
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
      '| Domain | Verdict | Google | Cloudflare | Quad9 | AdGuard | Feeds |',
      '| --- | --- | --- | --- | --- | --- | --- |',
      ...completedRows.map((r) => {
        const d = r.data!;
        const cf = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Cloudflare'))?.status ?? 'unavailable';
        const q9 = d.dnsThreatFilters.providers.find((p) => p.provider.includes('Quad9'))?.status ?? 'unavailable';
        const ag = d.dnsThreatFilters.providers.find((p) => p.provider.includes('AdGuard'))?.status ?? 'unavailable';
        return `| \`${d.domain}\` | ${d.verdict.toUpperCase()} | ${d.safeBrowsing.status.toUpperCase()} | ${cf.toUpperCase()} | ${q9.toUpperCase()} | ${ag.toUpperCase()} | ${d.threatIntel.listed ? d.threatIntel.sources.join(', ') : d.threatIntel.status.toUpperCase()} |`;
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

  const singleRow = rows.length === 1 ? rows[0]! : null;

  return (
    <div className="space-y-5">
      <form onSubmit={handleSubmit} noValidate className="brutal-card p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="safe-browsing-input"
            className="font-mono text-xs font-bold uppercase tracking-wider text-[#111111] dark:text-[#F5F4EF]"
          >
            Enter 1 domain for a visual report, or paste up to {MAX_DOMAINS}
          </label>
          <span className="font-mono text-[11px] text-[#52524E]">Cmd/Ctrl + Enter to check</span>
        </div>

        <textarea
          id="safe-browsing-input"
          rows={2}
          value={input}
          onChange={(e) => {
            setInput(e.target.value);
            if (error) setError(null);
          }}
          onKeyDown={handleKeyDown}
          placeholder="example.com"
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
                  <span>Check safety</span>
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
            7 live engines: Google, Cloudflare, Quad9, AdGuard, Phishing Army, OpenPhish, URLhaus.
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

      {/* SINGLE-DOMAIN VISUAL 7-ENGINE REPORT CARD */}
      {singleRow && (
        <section className="brutal-card overflow-hidden" aria-label={`Safety report for ${singleRow.domain}`}>
          {singleRow.loading ? (
            <div className="flex items-center gap-2.5 p-6 text-sm font-semibold text-[#111111] dark:text-[#F5F4EF]">
              <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
              <span>Checking {singleRow.domain} across 7 safety engines...</span>
            </div>
          ) : singleRow.error || !singleRow.data ? (
            <div className="p-6 text-sm text-[#C81E1E] dark:text-[#FCA5A5]">
              {singleRow.error ?? 'Could not complete safety check.'}
            </div>
          ) : (() => {
            const d = singleRow.data;
            const cards = buildEngineCards(d);
            const flaggedCount = cards.filter((c) => c.status === 'flagged' || c.status === 'blocked').length;
            const vtUrl =
              d.virusTotalUrl ??
              `https://www.virustotal.com/gui/domain/${encodeURIComponent(d.domain)}`;

            return (
              <>
                <div
                  className={`flex flex-col gap-3 border-b-2 border-[#111111] p-5 sm:flex-row sm:items-center sm:justify-between dark:border-[#353530] ${
                    d.verdict === 'flagged'
                      ? 'bg-[#FF4D4D]/15 dark:bg-[#DC2626]/20'
                      : d.verdict === 'clean'
                        ? 'bg-[#B7F52A]/25 dark:bg-[#B7F52A]/12'
                        : 'bg-[#F7F6F2] dark:bg-[#232320]'
                  }`}
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`brutal-badge gap-1 ${statusPillClass(d.verdict)}`}>
                        {d.verdict === 'flagged' ? (
                          <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                        )}
                        <span>
                          {d.verdict === 'flagged'
                            ? `FLAGGED (${flaggedCount})`
                            : d.verdict === 'clean'
                              ? 'CLEAN'
                              : 'UNAVAILABLE'}
                        </span>
                      </span>
                      <span className="font-mono text-base font-bold text-[#111111] dark:text-[#F5F4EF] sm:text-lg">
                        {d.domain}
                      </span>
                    </div>
                    <p className="text-sm font-semibold text-[#111111] dark:text-[#F5F4EF]">
                      {d.verdict === 'flagged'
                        ? 'Warning: at least one safety engine flagged this domain.'
                        : d.verdict === 'clean'
                          ? 'Looks clean based on the engines checked below.'
                          : 'Checks could not complete right now.'}
                    </p>
                    <p className="text-xs text-[#2A2A28] dark:text-[#D6D5CE]">{d.summary}</p>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    <span className="font-mono text-[11px] text-[#52524E] dark:text-[#9B9A92]">
                      Checked{' '}
                      {new Date(d.checkedAt).toLocaleTimeString('en-US', {
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </span>
                    <button
                      type="button"
                      onClick={() => void runCheck(d.domain, { force: true })}
                      className="brutal-btn brutal-btn-secondary h-9 px-3 text-xs"
                    >
                      <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Re-check</span>
                    </button>
                    <a
                      href={`/domain-research?domain=${encodeURIComponent(d.domain)}`}
                      className="brutal-btn brutal-btn-dark h-9 px-3.5 text-xs"
                    >
                      <span>Check Wayback &amp; history</span>
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </a>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 p-5 sm:grid-cols-2 lg:grid-cols-3">
                  {cards.map((card) => (
                    <div
                      key={card.name}
                      className={`flex flex-col justify-between gap-2 border-2 p-3.5 ${
                        card.status === 'flagged' || card.status === 'blocked'
                          ? 'border-[#C81E1E] bg-[#FF4D4D]/10 dark:border-[#DC2626]'
                          : 'border-[#111111]/20 bg-[#F7F6F2] dark:border-[#353530] dark:bg-[#232320]'
                      }`}
                    >
                      <div className="space-y-1">
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-display text-sm font-bold text-[#111111] dark:text-[#F5F4EF]">
                            {card.name}
                          </span>
                          <span className={`brutal-badge shrink-0 ${statusPillClass(card.status)}`}>
                            {formatProviderLabel(card.status)}
                          </span>
                        </div>
                        <div className="font-mono text-[10px] uppercase tracking-wider text-[#52524E]">
                          {card.category}
                        </div>
                        <p className="pt-1 text-xs leading-relaxed text-[#2A2A28] dark:text-[#D6D5CE]">
                          {card.note}
                        </p>
                      </div>

                      {card.href && (
                        <a
                          href={card.href}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#111111] underline underline-offset-2 hover:text-[#2A7A00] dark:text-[#B7F52A]"
                        >
                          <span>Open official report</span>
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>

                {/* External deep links & honest limitations */}
                <div className="space-y-3 border-t-2 border-[#111111]/15 bg-[#F7F6F2] p-4 dark:border-[#353530] dark:bg-[#141412]">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <a
                      href={d.safeBrowsing.transparencyReportUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="brutal-btn brutal-btn-secondary h-9 px-3.5 text-xs"
                    >
                      <span>Open Google Transparency Report</span>
                      <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    </a>
                    <a
                      href={vtUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="brutal-btn brutal-btn-secondary h-9 px-3.5 text-xs"
                    >
                      <span>View 70+ engines on VirusTotal</span>
                      <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    </a>
                  </div>
                  <p className="text-xs leading-relaxed text-[#52524E] dark:text-[#9B9A92]">
                    <strong className="text-[#111111] dark:text-[#F5F4EF]">What this check cannot verify:</strong>{' '}
                    No public tool can see private Google Search Console manual penalties, ranking drops, or hidden server files. Clean results only mean the domain is not flagged by these listed engines right now.
                  </p>
                </div>
              </>
            );
          })()}
        </section>
      )}

      {/* MULTI-DOMAIN BULK TABLE (2 to 25 domains) */}
      {rows.length > 1 && (
        <section className="brutal-card overflow-hidden" aria-label="Bulk safe browsing results">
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
            <table className="w-full min-w-[860px] border-collapse text-left font-mono text-xs">
              <thead>
                <tr className="border-b-2 border-[#111111] bg-[#F7F6F2] text-[10px] uppercase tracking-wider text-[#52524E] dark:border-[#353530] dark:bg-[#232320]">
                  <th className="px-3.5 py-2.5">Domain</th>
                  <th className="px-3.5 py-2.5">Verdict</th>
                  <th className="px-3.5 py-2.5">Google</th>
                  <th className="px-3.5 py-2.5">Cloudflare</th>
                  <th className="px-3.5 py-2.5">Quad9</th>
                  <th className="px-3.5 py-2.5">AdGuard</th>
                  <th className="px-3.5 py-2.5">Feeds</th>
                  <th className="px-3.5 py-2.5">Reports</th>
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
                  const ag = d?.dnsThreatFilters.providers.find((p) =>
                    p.provider.includes('AdGuard')
                  );
                  const vtUrl =
                    d?.virusTotalUrl ??
                    `https://www.virustotal.com/gui/domain/${encodeURIComponent(row.domain)}`;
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
                        <td colSpan={7} className="px-3.5 py-3 text-[#52524E]">
                          <span className="inline-flex items-center gap-1.5">
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                            <span>Checking 7 engines...</span>
                          </span>
                        </td>
                      ) : row.error || !d ? (
                        <td colSpan={7} className="px-3.5 py-3 text-[#C81E1E] dark:text-[#FCA5A5]">
                          {row.error ?? 'Unavailable'}
                        </td>
                      ) : (
                        <>
                          <td className="px-3.5 py-3">
                            <span className={`brutal-badge gap-1 ${statusPillClass(d.verdict)}`}>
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
                            <span className={`brutal-badge ${statusPillClass(ag?.status ?? 'unavailable')}`}>
                              {formatProviderLabel(ag?.status ?? 'unavailable')}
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
                            <div className="flex items-center gap-2.5">
                              <a
                                href={d.safeBrowsing.transparencyReportUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-0.5 font-semibold text-[#111111] underline underline-offset-2 hover:text-[#2A7A00] dark:text-[#B7F52A]"
                              >
                                <span>Google</span>
                                <ExternalLink className="h-3 w-3" aria-hidden="true" />
                              </a>
                              <a
                                href={vtUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-0.5 font-semibold text-[#52524E] underline underline-offset-2 hover:text-[#111111] dark:text-[#9B9A92] dark:hover:text-[#B7F52A]"
                              >
                                <span>VT</span>
                                <ExternalLink className="h-3 w-3" aria-hidden="true" />
                              </a>
                            </div>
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
