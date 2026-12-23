import { fetch } from 'undici';
import { LruCache } from '../dsa/lruCache.js';
import { PerHostThrottle } from './rdap.js';

export type CertHistoryStatus = 'found' | 'none' | 'unavailable';

export interface CertHistoryInfo {
  status: CertHistoryStatus;
  totalCerts: number;
  firstYear: number | null;
  lastYear: number | null;
  uniqueSubdomainCount: number;
  sampleSubdomains: string[];
  hasSubdomainBurst: boolean;
  note: string;
  crtShUrl: string;
  checkedAt: string;
  cached: boolean;
}

interface GenericCertEntry {
  not_before?: unknown;
  name_value?: unknown;
  common_name?: unknown;
  match?: unknown;
  matches?: unknown;
  dns_names?: unknown;
}

interface CtLogsResponse {
  rows?: unknown;
}

export type CertHistoryFetcher = (
  url: string,
  init?: { signal?: AbortSignal; headers?: Record<string, string> }
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

const CERT_CACHE_MAX = 1_500;
const CERT_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours
const CERT_TIMEOUT_MS = 3_500;
const MAX_CERT_ROWS = 1_000;
const MAX_SAMPLE_SUBDOMAINS = 8;
const SUBDOMAIN_BURST_THRESHOLD = 25;

const ctThrottle = new PerHostThrottle(2, 250);

const certCache = new LruCache<string, CertHistoryInfo>({
  maxCapacity: CERT_CACHE_MAX,
  ttlMs: CERT_CACHE_TTL_MS,
  sweepIntervalMs: 10 * 60 * 1000,
});

const inFlightCerts = new Map<string, Promise<CertHistoryInfo>>();

async function defaultCtFetch(
  url: string,
  init?: { signal?: AbortSignal; headers?: Record<string, string> }
): Promise<{ ok: boolean; status: number; json(): Promise<unknown> }> {
  const res = await fetch(url, {
    method: 'GET',
    signal: init?.signal,
    headers: {
      accept: 'application/json',
      'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
      ...(init?.headers ?? {}),
    },
  });
  return {
    ok: res.ok,
    status: res.status,
    json: () => res.json(),
  };
}

/**
 * External browser URL for inspecting Certificate Transparency logs.
 * Uses ctlogs.dev instead of crt.sh (which frequently returns Apache 404/502 errors).
 * Function name and CertHistoryInfo.crtShUrl field are preserved for contract compatibility.
 */
export function buildCrtShUrl(domain: string): string {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, '');
  return `https://ctlogs.dev/search?q=${encodeURIComponent(normalized)}`;
}

export function clearCertHistoryCacheForTest(): void {
  certCache.clear();
  inFlightCerts.clear();
}

function extractCertRows(raw: unknown): GenericCertEntry[] | null {
  if (Array.isArray(raw)) {
    return raw as GenericCertEntry[];
  }
  if (raw && typeof raw === 'object') {
    const obj = raw as CtLogsResponse;
    if (Array.isArray(obj.rows)) {
      return obj.rows as GenericCertEntry[];
    }
  }
  return null;
}

function parseCertRows(
  rowsInput: GenericCertEntry[],
  normalized: string,
  crtShUrl: string,
  checkedAt: string
): CertHistoryInfo {
  if (rowsInput.length === 0) {
    return {
      status: 'none',
      totalCerts: 0,
      firstYear: null,
      lastYear: null,
      uniqueSubdomainCount: 0,
      sampleSubdomains: [],
      hasSubdomainBurst: false,
      note: 'No historical SSL certificates found in Certificate Transparency logs.',
      crtShUrl,
      checkedAt,
      cached: false,
    };
  }

  const rows = rowsInput.slice(0, MAX_CERT_ROWS);
  const subdomains = new Set<string>();
  let firstYear: number | null = null;
  let lastYear: number | null = null;
  const wwwApex = `www.${normalized}`;

  for (const row of rows) {
    if (typeof row?.not_before === 'string') {
      const yearMatch = /^(\d{4})/.exec(row.not_before.trim());
      if (yearMatch?.[1]) {
        const yr = Number.parseInt(yearMatch[1], 10);
        if (yr >= 1995 && yr <= 2100) {
          if (firstYear === null || yr < firstYear) firstYear = yr;
          if (lastYear === null || yr > lastYear) lastYear = yr;
        }
      }
    }

    const rawNames: string[] = [];
    // crt.sh shape
    if (typeof row?.name_value === 'string') {
      rawNames.push(...row.name_value.split(/\r?\n/));
    }
    if (typeof row?.common_name === 'string') {
      rawNames.push(row.common_name);
    }
    // ctlogs.dev shape
    if (typeof row?.match === 'string') {
      rawNames.push(row.match);
    }
    if (Array.isArray(row?.matches)) {
      for (const m of row.matches) {
        if (typeof m === 'string') rawNames.push(m);
      }
    }
    // Cert Spotter shape
    if (Array.isArray(row?.dns_names)) {
      for (const d of row.dns_names) {
        if (typeof d === 'string') rawNames.push(d);
      }
    }

    for (const candidate of rawNames) {
      const cleaned = candidate.trim().toLowerCase().replace(/^\*\./, '').replace(/\.+$/, '');
      if (!cleaned || !cleaned.endsWith(`.${normalized}`)) continue;
      if (cleaned === normalized || cleaned === wwwApex) continue;
      subdomains.add(cleaned);
    }
  }

  const totalCerts = rowsInput.length;
  const uniqueSubdomainCount = subdomains.size;
  const sampleSubdomains = [...subdomains].sort().slice(0, MAX_SAMPLE_SUBDOMAINS);
  const hasSubdomainBurst = uniqueSubdomainCount >= SUBDOMAIN_BURST_THRESHOLD;

  const spanLabel =
    firstYear !== null && lastYear !== null
      ? firstYear === lastYear
        ? `in ${firstYear}`
        : `from ${firstYear} to ${lastYear}`
      : 'in past logs';
  const certLabel = totalCerts > MAX_CERT_ROWS ? `${MAX_CERT_ROWS}+` : String(totalCerts);
  const subLabel =
    uniqueSubdomainCount === 1
      ? '1 unique subdomain'
      : `${uniqueSubdomainCount} unique subdomains`;

  const note = hasSubdomainBurst
    ? `Found ${certLabel} SSL certs ${spanLabel} across ${subLabel} (high subdomain count; inspect for past spam or wildcard misuse).`
    : uniqueSubdomainCount > 0
      ? `Found ${certLabel} SSL certs ${spanLabel} across ${subLabel}.`
      : `Found ${certLabel} SSL ${totalCerts === 1 ? 'cert' : 'certs'} ${spanLabel}.`;

  return {
    status: 'found',
    totalCerts,
    firstYear,
    lastYear,
    uniqueSubdomainCount,
    sampleSubdomains,
    hasSubdomainBurst,
    note,
    crtShUrl,
    checkedAt,
    cached: false,
  };
}

async function fetchJsonWithTimeout(
  url: string,
  hostKey: string,
  fetcher: CertHistoryFetcher,
  useThrottle: boolean
): Promise<{ ok: boolean; status: number; rows: GenericCertEntry[] | null }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CERT_TIMEOUT_MS);
  timer.unref();

  const execute = async () =>
    fetcher(url, {
      signal: controller.signal,
      headers: { accept: 'application/json' },
    });

  try {
    const res = useThrottle
      ? await ctThrottle.run(hostKey, controller.signal, execute)
      : await execute();
    if (!res.ok) {
      return { ok: false, status: res.status, rows: null };
    }
    const raw = (await res.json()) as unknown;
    const rows = extractCertRows(raw);
    return { ok: rows !== null, status: res.status, rows };
  } catch {
    return { ok: false, status: 0, rows: null };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkCertHistory(
  domain: string,
  options?: { fetcher?: CertHistoryFetcher }
): Promise<CertHistoryInfo> {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, '');
  const checkedAt = new Date().toISOString();
  const crtShUrl = buildCrtShUrl(normalized);

  if (!normalized || !normalized.includes('.')) {
    return {
      status: 'unavailable',
      totalCerts: 0,
      firstYear: null,
      lastYear: null,
      uniqueSubdomainCount: 0,
      sampleSubdomains: [],
      hasSubdomainBurst: false,
      note: 'Invalid domain name for Certificate Transparency lookup.',
      crtShUrl,
      checkedAt,
      cached: false,
    };
  }

  const useCache = !options?.fetcher;
  if (useCache) {
    const cached = certCache.get(normalized);
    if (cached) {
      return { ...cached, cached: true };
    }
    const existing = inFlightCerts.get(normalized);
    if (existing) {
      const shared = await existing;
      return { ...shared, cached: true };
    }
  }

  const run = async (): Promise<CertHistoryInfo> => {
    const fetcher = options?.fetcher ?? defaultCtFetch;
    const useThrottle = !options?.fetcher;

    // 1. Primary: ctlogs.dev JSON API (fast, reliable drop-in replacement for crt.sh)
    const primaryUrl = `https://ctlogs.dev/search?q=${encodeURIComponent(`*.${normalized}`)}&output=json`;
    const primary = await fetchJsonWithTimeout(primaryUrl, 'ctlogs.dev', fetcher, useThrottle);
    if (primary.ok && primary.rows) {
      const result = parseCertRows(primary.rows, normalized, crtShUrl, checkedAt);
      if (useCache) certCache.set(normalized, result);
      return result;
    }

    // 2. Fallback: SSLMate Cert Spotter public issuances API
    const fallbackUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(normalized)}&include_subdomains=true&expand=dns_names`;
    const fallback = await fetchJsonWithTimeout(fallbackUrl, 'api.certspotter.com', fetcher, useThrottle);
    if (fallback.ok && fallback.rows) {
      const result = parseCertRows(fallback.rows, normalized, crtShUrl, checkedAt);
      if (useCache) certCache.set(normalized, result);
      return result;
    }

    return {
      status: 'unavailable',
      totalCerts: 0,
      firstYear: null,
      lastYear: null,
      uniqueSubdomainCount: 0,
      sampleSubdomains: [],
      hasSubdomainBurst: false,
      note: 'Certificate Transparency logs did not respond in time. Open ctlogs.dev directly to inspect.',
      crtShUrl,
      checkedAt,
      cached: false,
    };
  };

  if (!useCache) {
    return await run();
  }

  const promise = run().finally(() => {
    inFlightCerts.delete(normalized);
  });
  inFlightCerts.set(normalized, promise);
  return await promise;
}
