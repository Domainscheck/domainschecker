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

interface CrtShEntry {
  not_before?: unknown;
  name_value?: unknown;
  common_name?: unknown;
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

const crtThrottle = new PerHostThrottle(2, 250);

const certCache = new LruCache<string, CertHistoryInfo>({
  maxCapacity: CERT_CACHE_MAX,
  ttlMs: CERT_CACHE_TTL_MS,
  sweepIntervalMs: 10 * 60 * 1000,
});

const inFlightCerts = new Map<string, Promise<CertHistoryInfo>>();

async function defaultCrtShFetch(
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

export function buildCrtShUrl(domain: string): string {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, '');
  return `https://crt.sh/?q=${encodeURIComponent(normalized)}`;
}

export function clearCertHistoryCacheForTest(): void {
  certCache.clear();
  inFlightCerts.clear();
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
    const fetcher = options?.fetcher ?? defaultCrtShFetch;
    const apiUrl = `https://crt.sh/?q=${encodeURIComponent(`%.${normalized}`)}&output=json`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), CERT_TIMEOUT_MS);
    timer.unref();

    const execute = async () =>
      fetcher(apiUrl, {
        signal: controller.signal,
        headers: { accept: 'application/json' },
      });

    try {
      const res = options?.fetcher
        ? await execute()
        : await crtThrottle.run('crt.sh', controller.signal, execute);

      if (!res.ok) {
        return {
          status: 'unavailable',
          totalCerts: 0,
          firstYear: null,
          lastYear: null,
          uniqueSubdomainCount: 0,
          sampleSubdomains: [],
          hasSubdomainBurst: false,
          note: `crt.sh did not return records (HTTP ${res.status}). Open crt.sh directly to inspect.`,
          crtShUrl,
          checkedAt,
          cached: false,
        };
      }

      const raw = (await res.json()) as unknown;
      if (!Array.isArray(raw)) {
        return {
          status: 'unavailable',
          totalCerts: 0,
          firstYear: null,
          lastYear: null,
          uniqueSubdomainCount: 0,
          sampleSubdomains: [],
          hasSubdomainBurst: false,
          note: 'crt.sh returned an unexpected response format. Open crt.sh directly to inspect.',
          crtShUrl,
          checkedAt,
          cached: false,
        };
      }

      if (raw.length === 0) {
        const noneResult: CertHistoryInfo = {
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
        if (useCache) certCache.set(normalized, noneResult);
        return noneResult;
      }

      const rows = raw.slice(0, MAX_CERT_ROWS) as CrtShEntry[];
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
        if (typeof row?.name_value === 'string') {
          rawNames.push(...row.name_value.split(/\r?\n/));
        }
        if (typeof row?.common_name === 'string') {
          rawNames.push(row.common_name);
        }

        for (const candidate of rawNames) {
          const cleaned = candidate.trim().toLowerCase().replace(/^\*\./, '').replace(/\.+$/, '');
          if (!cleaned || !cleaned.endsWith(`.${normalized}`)) continue;
          if (cleaned === normalized || cleaned === wwwApex) continue;
          subdomains.add(cleaned);
        }
      }

      const totalCerts = raw.length;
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

      const foundResult: CertHistoryInfo = {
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

      if (useCache) certCache.set(normalized, foundResult);
      return foundResult;
    } catch {
      return {
        status: 'unavailable',
        totalCerts: 0,
        firstYear: null,
        lastYear: null,
        uniqueSubdomainCount: 0,
        sampleSubdomains: [],
        hasSubdomainBurst: false,
        note: 'crt.sh timed out or could not be reached. Open crt.sh directly to inspect.',
        crtShUrl,
        checkedAt,
        cached: false,
      };
    } finally {
      clearTimeout(timer);
    }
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
