import { fetch } from 'undici';
import { LruCache } from '../dsa/lruCache.js';

export type SafeBrowsingStatus = 'clean' | 'flagged' | 'unavailable';
export type SafeBrowsingProvider = 'google_web_risk' | 'google_safe_browsing' | 'none';
export type SafeBrowsingThreatType =
  | 'MALWARE'
  | 'SOCIAL_ENGINEERING'
  | 'UNWANTED_SOFTWARE'
  | 'SOCIAL_ENGINEERING_EXTENDED_COVERAGE';

export interface SafeBrowsingResult {
  status: SafeBrowsingStatus;
  provider: SafeBrowsingProvider;
  threats: SafeBrowsingThreatType[];
  checkedUrls: string[];
  expireTime: string | null;
  transparencyReportUrl: string;
  checkedAt: string;
  cached: boolean;
  note: string;
}

export interface SafeBrowsingFetcherResponse {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

export type SafeBrowsingFetcher = (
  url: string,
  init?: {
    method?: string;
    signal?: AbortSignal;
    headers?: Record<string, string>;
    body?: string;
  }
) => Promise<SafeBrowsingFetcherResponse>;

export interface SafeBrowsingDeps {
  fetcher?: SafeBrowsingFetcher;
  webRiskApiKey?: string;
  safeBrowsingApiKey?: string;
  allowNonCommercial?: boolean;
  dailyCap?: number;
  monthlyCap?: number;
  nowMs?: () => number;
}

interface WebRiskResponse {
  threat?: {
    threatTypes?: unknown;
    expireTime?: unknown;
  };
}

interface SafeBrowsingV4Response {
  matches?: Array<{
    threatType?: unknown;
    cacheDuration?: unknown;
  }>;
}

const SAFE_BROWSING_CACHE_MAX = 3_000;
const SAFE_BROWSING_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours for clean results
const SAFE_BROWSING_TIMEOUT_MS = 2_500;
const CIRCUIT_OPEN_DURATION_MS = 5 * 60 * 1000; // 5 minutes cooldown on 429/quota errors
const DEFAULT_DAILY_CAP = 2_500;
const DEFAULT_MONTHLY_CAP = 85_000; // Safely below Google Web Risk 100,000/month free tier

function parsePositiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name]?.trim();
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function getUtcDayKey(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

function getUtcMonthKey(ms: number): string {
  return new Date(ms).toISOString().slice(0, 7);
}

const WEB_RISK_THREAT_TYPES: readonly SafeBrowsingThreatType[] = [
  'MALWARE',
  'SOCIAL_ENGINEERING',
  'UNWANTED_SOFTWARE',
  'SOCIAL_ENGINEERING_EXTENDED_COVERAGE',
];

const V4_THREAT_TYPES: readonly SafeBrowsingThreatType[] = [
  'MALWARE',
  'SOCIAL_ENGINEERING',
  'UNWANTED_SOFTWARE',
];

const VALID_THREAT_TYPE_SET = new Set<string>(WEB_RISK_THREAT_TYPES);

const THREAT_LABEL_MAP: Record<SafeBrowsingThreatType, string> = {
  MALWARE: 'Malware',
  SOCIAL_ENGINEERING: 'Phishing / Social engineering',
  UNWANTED_SOFTWARE: 'Unwanted software',
  SOCIAL_ENGINEERING_EXTENDED_COVERAGE: 'Phishing (extended coverage)',
};

export function formatSafeBrowsingThreatLabel(threat: SafeBrowsingThreatType): string {
  return THREAT_LABEL_MAP[threat] ?? threat;
}

export function buildTransparencyReportUrl(domain: string): string {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, '');
  return `https://transparencyreport.google.com/safe-browsing/search?url=${encodeURIComponent(normalized)}`;
}

function normalizeDomainKey(domain: string): string {
  return domain.trim().toLowerCase().replace(/^https?:\/\//, '').split(/[/?#]/)[0]?.replace(/\.+$/, '') ?? '';
}

function sanitizeThreatTypes(raw: unknown): SafeBrowsingThreatType[] {
  if (!Array.isArray(raw)) return [];
  const out = new Set<SafeBrowsingThreatType>();
  for (const item of raw) {
    if (typeof item === 'string' && VALID_THREAT_TYPE_SET.has(item)) {
      out.add(item as SafeBrowsingThreatType);
    }
  }
  return [...out];
}

function parseV4CacheDurationMs(raw: unknown): number | null {
  if (typeof raw !== 'string') return null;
  const match = /^(\d+(?:\.\d+)?)s$/i.exec(raw.trim());
  if (!match?.[1]) return null;
  const seconds = Number.parseFloat(match[1]);
  if (!Number.isFinite(seconds) || seconds <= 0) return null;
  return Math.round(seconds * 1000);
}

async function defaultSafeBrowsingFetch(
  url: string,
  init?: {
    method?: string;
    signal?: AbortSignal;
    headers?: Record<string, string>;
    body?: string;
  }
): Promise<SafeBrowsingFetcherResponse> {
  const res = await fetch(url, {
    method: init?.method ?? 'GET',
    signal: init?.signal,
    headers: {
      'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
      accept: 'application/json',
      ...(init?.headers ?? {}),
    },
    body: init?.body,
  });
  return {
    ok: res.ok,
    status: res.status,
    json: () => res.json(),
  };
}

function isFlaggedEntryExpired(entry: SafeBrowsingResult, nowMs: number): boolean {
  if (entry.status !== 'flagged' || !entry.expireTime) return false;
  const parsed = Date.parse(entry.expireTime);
  if (Number.isNaN(parsed)) return false;
  return nowMs >= parsed;
}

function resolveConfig(deps?: SafeBrowsingDeps): {
  provider: SafeBrowsingProvider;
  apiKey: string;
} {
  const webRiskKey = (deps?.webRiskApiKey ?? process.env['GOOGLE_WEB_RISK_API_KEY'] ?? '').trim();
  if (webRiskKey) {
    return { provider: 'google_web_risk', apiKey: webRiskKey };
  }

  const safeBrowsingKey = (
    deps?.safeBrowsingApiKey ??
    process.env['GOOGLE_SAFE_BROWSING_API_KEY'] ??
    ''
  ).trim();
  const allowNonCommercial =
    deps?.allowNonCommercial ??
    (process.env['SAFE_BROWSING_ALLOW_NON_COMMERCIAL'] ?? '').trim().toLowerCase() === 'true';

  if (safeBrowsingKey && allowNonCommercial) {
    return { provider: 'google_safe_browsing', apiKey: safeBrowsingKey };
  }

  return { provider: 'none', apiKey: '' };
}

export class SafeBrowsingClient {
  private readonly cache: LruCache<string, SafeBrowsingResult>;
  private readonly inFlight = new Map<string, Promise<SafeBrowsingResult>>();
  private readonly defaultDailyCap: number;
  private readonly defaultMonthlyCap: number;
  private circuitOpenUntilMs = 0;
  private currentDayKey = getUtcDayKey(Date.now());
  private currentMonthKey = getUtcMonthKey(Date.now());
  private dailyUsed = 0;
  private monthlyUsed = 0;

  constructor(options?: {
    maxCapacity?: number;
    ttlMs?: number;
    dailyCap?: number;
    monthlyCap?: number;
  }) {
    this.cache = new LruCache<string, SafeBrowsingResult>({
      maxCapacity: options?.maxCapacity ?? SAFE_BROWSING_CACHE_MAX,
      ttlMs: options?.ttlMs ?? SAFE_BROWSING_CACHE_TTL_MS,
      sweepIntervalMs: 5 * 60 * 1000,
    });
    this.defaultDailyCap =
      options?.dailyCap ?? parsePositiveIntEnv('GOOGLE_WEB_RISK_DAILY_CAP', DEFAULT_DAILY_CAP);
    this.defaultMonthlyCap =
      options?.monthlyCap ??
      parsePositiveIntEnv('GOOGLE_WEB_RISK_MONTHLY_CAP', DEFAULT_MONTHLY_CAP);
  }

  private syncBudgetWindows(nowMs: number): void {
    const dayKey = getUtcDayKey(nowMs);
    if (dayKey !== this.currentDayKey) {
      this.currentDayKey = dayKey;
      this.dailyUsed = 0;
    }
    const monthKey = getUtcMonthKey(nowMs);
    if (monthKey !== this.currentMonthKey) {
      this.currentMonthKey = monthKey;
      this.monthlyUsed = 0;
    }
  }

  public isCached(domain: string): boolean {
    const normalized = normalizeDomainKey(domain);
    if (!normalized) return false;
    const cfg = resolveConfig();
    if (cfg.provider === 'none') return true;
    const cached = this.cache.get(normalized);
    if (!cached || cached.provider !== cfg.provider) return false;
    if (isFlaggedEntryExpired(cached, Date.now())) {
      this.cache.delete(normalized);
      return false;
    }
    return true;
  }

  public status(): {
    configured: boolean;
    provider: SafeBrowsingProvider;
    circuitOpen: boolean;
    cacheSize: number;
    dailyUsed: number;
    dailyCap: number;
    monthlyUsed: number;
    monthlyCap: number;
  } {
    const nowMs = Date.now();
    this.syncBudgetWindows(nowMs);
    const cfg = resolveConfig();
    return {
      configured: cfg.provider !== 'none',
      provider: cfg.provider,
      circuitOpen: nowMs < this.circuitOpenUntilMs,
      cacheSize: this.cache.stats().size,
      dailyUsed: this.dailyUsed,
      dailyCap: this.defaultDailyCap,
      monthlyUsed: this.monthlyUsed,
      monthlyCap: this.defaultMonthlyCap,
    };
  }

  public resetForTest(): void {
    this.cache.clear();
    this.inFlight.clear();
    this.circuitOpenUntilMs = 0;
    this.dailyUsed = 0;
    this.monthlyUsed = 0;
    const nowMs = Date.now();
    this.currentDayKey = getUtcDayKey(nowMs);
    this.currentMonthKey = getUtcMonthKey(nowMs);
  }

  public async check(domain: string, deps?: SafeBrowsingDeps): Promise<SafeBrowsingResult> {
    const normalized = normalizeDomainKey(domain);
    const nowFn = deps?.nowMs ?? (() => Date.now());
    const nowMs = nowFn();
    const checkedAt = new Date(nowMs).toISOString();
    const transparencyReportUrl = buildTransparencyReportUrl(normalized || domain);

    if (!normalized || !normalized.includes('.')) {
      return {
        status: 'unavailable',
        provider: 'none',
        threats: [],
        checkedUrls: [],
        expireTime: null,
        transparencyReportUrl,
        checkedAt,
        cached: false,
        note: 'Invalid domain name for Safe Browsing check.',
      };
    }

    const cfg = resolveConfig(deps);
    if (cfg.provider === 'none') {
      return {
        status: 'unavailable',
        provider: 'none',
        threats: [],
        checkedUrls: [],
        expireTime: null,
        transparencyReportUrl,
        checkedAt,
        cached: false,
        note: 'Live Google Web Risk lookup is not configured on this server. Open Google Transparency Report to check directly.',
      };
    }

    const cacheAllowed = !deps?.fetcher;
    if (cacheAllowed) {
      const cached = this.cache.get(normalized);
      if (cached && cached.provider === cfg.provider) {
        if (!isFlaggedEntryExpired(cached, nowMs)) {
          return { ...cached, cached: true };
        }
        // Expire stale warnings immediately per Google Safe Browsing / Web Risk policy
        this.cache.delete(normalized);
      }
    }

    // Circuit breaker check (prevents hammering quota-exhausted Google endpoints)
    if (nowMs < this.circuitOpenUntilMs) {
      return {
        status: 'unavailable',
        provider: cfg.provider,
        threats: [],
        checkedUrls: [`https://${normalized}/`],
        expireTime: null,
        transparencyReportUrl,
        checkedAt,
        cached: false,
        note: 'Google Safe Browsing lookup is temporarily paused after a quota or rate-limit response. Open Google Transparency Report to check directly.',
      };
    }

    const key = `${cfg.provider}:${normalized}`;
    const existing = this.inFlight.get(key);
    if (existing && cacheAllowed) {
      const shared = await existing;
      return { ...shared, cached: true };
    }

    // Hard daily / monthly budget guardrail (prevents surprise Google Cloud bills)
    this.syncBudgetWindows(nowMs);
    const dailyCap = deps?.dailyCap ?? this.defaultDailyCap;
    const monthlyCap = deps?.monthlyCap ?? this.defaultMonthlyCap;
    if (this.dailyUsed >= dailyCap || this.monthlyUsed >= monthlyCap) {
      return {
        status: 'unavailable',
        provider: cfg.provider,
        threats: [],
        checkedUrls: [`https://${normalized}/`],
        expireTime: null,
        transparencyReportUrl,
        checkedAt,
        cached: false,
        note: 'Server Google Safe Browsing safety cap reached for now. Free threat filters remain active; open Google Transparency Report to verify directly.',
      };
    }

    // Increment strictly right before an actual outbound HTTP call
    this.dailyUsed++;
    this.monthlyUsed++;

    const run = async (): Promise<SafeBrowsingResult> => {
      const fetcher = deps?.fetcher ?? defaultSafeBrowsingFetch;
      const result =
        cfg.provider === 'google_web_risk'
          ? await this.queryWebRisk(normalized, cfg.apiKey, transparencyReportUrl, fetcher, nowFn)
          : await this.querySafeBrowsingV4(normalized, cfg.apiKey, transparencyReportUrl, fetcher, nowFn);

      if (cacheAllowed && result.status !== 'unavailable') {
        this.cache.set(normalized, result);
      }
      return result;
    };

    if (!cacheAllowed) {
      return await run();
    }

    const promise = run().finally(() => {
      this.inFlight.delete(key);
    });
    this.inFlight.set(key, promise);
    return await promise;
  }

  private isQuotaStatus(status: number, payload: unknown): boolean {
    if (status === 429) return true;
    if (status === 403 && payload && typeof payload === 'object') {
      const text = JSON.stringify(payload).toLowerCase();
      return text.includes('quota') || text.includes('ratelimit') || text.includes('rate_limit');
    }
    return false;
  }

  private async queryWebRisk(
    domain: string,
    apiKey: string,
    transparencyReportUrl: string,
    fetcher: SafeBrowsingFetcher,
    nowFn: () => number
  ): Promise<SafeBrowsingResult> {
    const targetUrl = `https://${domain}/`;
    const checkedUrls = [targetUrl];
    const params = new URLSearchParams();
    params.set('uri', targetUrl);
    for (const threat of WEB_RISK_THREAT_TYPES) {
      params.append('threatTypes', threat);
    }
    params.set('key', apiKey);

    const endpoint = `https://webrisk.googleapis.com/v1/uris:search?${params.toString()}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), SAFE_BROWSING_TIMEOUT_MS);
    timer.unref();

    try {
      const res = await fetcher(endpoint, { method: 'GET', signal: controller.signal });
      const checkedAt = new Date(nowFn()).toISOString();

      if (!res.ok) {
        let errPayload: unknown = null;
        try {
          errPayload = await res.json();
        } catch {
          // ignore non-json error body
        }
        if (this.isQuotaStatus(res.status, errPayload)) {
          this.circuitOpenUntilMs = nowFn() + CIRCUIT_OPEN_DURATION_MS;
          return {
            status: 'unavailable',
            provider: 'google_web_risk',
            threats: [],
            checkedUrls,
            expireTime: null,
            transparencyReportUrl,
            checkedAt,
            cached: false,
            note: 'Google Web Risk quota or rate limit reached. Open Google Transparency Report to check directly.',
          };
        }
        return {
          status: 'unavailable',
          provider: 'google_web_risk',
          threats: [],
          checkedUrls,
          expireTime: null,
          transparencyReportUrl,
          checkedAt,
          cached: false,
          note: `Google Web Risk lookup failed (HTTP ${res.status}). Open Google Transparency Report to check directly.`,
        };
      }

      const data = (await res.json()) as WebRiskResponse;
      const threats = sanitizeThreatTypes(data?.threat?.threatTypes);
      const expireTime =
        typeof data?.threat?.expireTime === 'string' && data.threat.expireTime.trim()
          ? data.threat.expireTime.trim()
          : null;

      if (threats.length > 0) {
        const labels = threats.map(formatSafeBrowsingThreatLabel).join(', ');
        return {
          status: 'flagged',
          provider: 'google_web_risk',
          threats,
          checkedUrls,
          expireTime,
          transparencyReportUrl,
          checkedAt,
          cached: false,
          note: `Flagged by Google Safe Browsing (Web Risk): ${labels}.`,
        };
      }

      return {
        status: 'clean',
        provider: 'google_web_risk',
        threats: [],
        checkedUrls,
        expireTime: null,
        transparencyReportUrl,
        checkedAt,
        cached: false,
        note: 'No active threats returned by Google Safe Browsing (Web Risk).',
      };
    } catch {
      return {
        status: 'unavailable',
        provider: 'google_web_risk',
        threats: [],
        checkedUrls,
        expireTime: null,
        transparencyReportUrl,
        checkedAt: new Date(nowFn()).toISOString(),
        cached: false,
        note: 'Google Web Risk request timed out or could not be completed. Open Google Transparency Report to check directly.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  private async querySafeBrowsingV4(
    domain: string,
    apiKey: string,
    transparencyReportUrl: string,
    fetcher: SafeBrowsingFetcher,
    nowFn: () => number
  ): Promise<SafeBrowsingResult> {
    const checkedUrls = [`https://${domain}/`, `http://${domain}/`];
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
    const body = JSON.stringify({
      client: {
        clientId: 'domainschecker',
        clientVersion: '1.0.0',
      },
      threatInfo: {
        threatTypes: [...V4_THREAT_TYPES],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: checkedUrls.map((url) => ({ url })),
      },
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), SAFE_BROWSING_TIMEOUT_MS);
    timer.unref();

    try {
      const res = await fetcher(endpoint, {
        method: 'POST',
        signal: controller.signal,
        headers: { 'content-type': 'application/json' },
        body,
      });
      const checkedAt = new Date(nowFn()).toISOString();

      if (!res.ok) {
        let errPayload: unknown = null;
        try {
          errPayload = await res.json();
        } catch {
          // ignore
        }
        if (this.isQuotaStatus(res.status, errPayload)) {
          this.circuitOpenUntilMs = nowFn() + CIRCUIT_OPEN_DURATION_MS;
          return {
            status: 'unavailable',
            provider: 'google_safe_browsing',
            threats: [],
            checkedUrls,
            expireTime: null,
            transparencyReportUrl,
            checkedAt,
            cached: false,
            note: 'Google Safe Browsing quota or rate limit reached. Open Google Transparency Report to check directly.',
          };
        }
        return {
          status: 'unavailable',
          provider: 'google_safe_browsing',
          threats: [],
          checkedUrls,
          expireTime: null,
          transparencyReportUrl,
          checkedAt,
          cached: false,
          note: `Google Safe Browsing lookup failed (HTTP ${res.status}). Open Google Transparency Report to check directly.`,
        };
      }

      const data = (await res.json()) as SafeBrowsingV4Response;
      const matches = Array.isArray(data?.matches) ? data.matches : [];
      const threats = sanitizeThreatTypes(matches.map((m) => m.threatType));

      if (threats.length > 0) {
        let minCacheMs: number | null = null;
        for (const m of matches) {
          const parsedMs = parseV4CacheDurationMs(m.cacheDuration);
          if (parsedMs !== null && (minCacheMs === null || parsedMs < minCacheMs)) {
            minCacheMs = parsedMs;
          }
        }
        const expireTime =
          minCacheMs !== null ? new Date(nowFn() + minCacheMs).toISOString() : null;
        const labels = threats.map(formatSafeBrowsingThreatLabel).join(', ');
        return {
          status: 'flagged',
          provider: 'google_safe_browsing',
          threats,
          checkedUrls,
          expireTime,
          transparencyReportUrl,
          checkedAt,
          cached: false,
          note: `Flagged by Google Safe Browsing: ${labels}.`,
        };
      }

      return {
        status: 'clean',
        provider: 'google_safe_browsing',
        threats: [],
        checkedUrls,
        expireTime: null,
        transparencyReportUrl,
        checkedAt,
        cached: false,
        note: 'No active threats returned by Google Safe Browsing.',
      };
    } catch {
      return {
        status: 'unavailable',
        provider: 'google_safe_browsing',
        threats: [],
        checkedUrls,
        expireTime: null,
        transparencyReportUrl,
        checkedAt: new Date(nowFn()).toISOString(),
        cached: false,
        note: 'Google Safe Browsing request timed out or could not be completed. Open Google Transparency Report to check directly.',
      };
    } finally {
      clearTimeout(timer);
    }
  }
}

export const safeBrowsing = new SafeBrowsingClient();
