import dns from 'node:dns/promises';
import net from 'node:net';
import { fetch } from 'undici';
import { LruCache } from '../dsa/lruCache.js';
import { sanitizeDomain } from '../dsa/sanitizer.js';
import { runWorkerPool } from '../dsa/workerPool.js';
import { rdapIndex } from '../data/rdapIndex.js';
import { safeBrowsing, type SafeBrowsingResult } from '../data/safeBrowsing.js';
import { threatIntel, type ThreatLookupResult } from '../data/threatIntel.js';
import { checkCertHistory, type CertHistoryInfo } from './certHistory.js';
import { checkDnsThreatFilters, type DnsThreatFiltersResult } from './dnsThreatFilters.js';
import { computePreBuyVerdict, type PreBuyVerdict } from './preBuyVerdict.js';
import {
  PerHostThrottle,
  computeAgeAndExpiry,
  normalizeRdapTarget,
  parseRegistrationDate,
} from './rdap.js';

export type AvailabilityState = 'available' | 'taken' | 'unknown';
export type VerificationSource = 'RDAP' | 'WHOIS' | 'DNS' | 'NONE';
export type WaybackStatus = 'found' | 'none' | 'unavailable';
export type ThreatStatus = 'flagged' | 'clean' | 'unavailable';

export const CORE_TLDS = [
  'com',
  'net',
  'org',
  'io',
  'ai',
  'co',
  'dev',
  'app',
  'xyz',
  'info',
  'me',
  'tech',
  'cloud',
  'sh',
  'uk',
  'ca',
  'au',
  'in',
] as const;

export type AvailabilityGroupId = 'popular' | 'business' | 'tech' | 'shop' | 'creative';

export const AVAILABILITY_GROUPS: Record<AvailabilityGroupId, readonly string[]> = {
  popular: CORE_TLDS,
  business: [
    'biz',
    'inc',
    'pro',
    'agency',
    'company',
    'consulting',
    'solutions',
    'services',
    'ventures',
    'partners',
    'group',
    'capital',
    'holdings',
    'global',
    'work',
  ],
  tech: [
    'software',
    'systems',
    'network',
    'digital',
    'codes',
    'tools',
    'run',
    'gg',
    'so',
    'to',
    'cc',
    'tv',
    'bot',
    'host',
    'zone',
  ],
  shop: [
    'shop',
    'store',
    'online',
    'site',
    'website',
    'market',
    'deals',
    'sale',
    'buy',
    'direct',
    'express',
    'boutique',
    'delivery',
    'supply',
    'trade',
  ],
  creative: [
    'design',
    'studio',
    'media',
    'art',
    'blog',
    'news',
    'live',
    'space',
    'world',
    'life',
    'club',
    'social',
    'today',
    'plus',
    'page',
  ],
};

export function isAvailabilityGroupId(raw: string | undefined): raw is AvailabilityGroupId {
  return raw === 'popular' || raw === 'business' || raw === 'tech' || raw === 'shop' || raw === 'creative';
}

const AVAILABILITY_CACHE_MAX = 2_000;
const AVAILABILITY_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const HISTORY_CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const RDAP_QUEUE_CEILING_MS = 12_000;
const RDAP_SUBTIMEOUT_MS = 3_500;
const WHOIS_SUBTIMEOUT_MS = 2_200;
const WAYBACK_SUBTIMEOUT_MS = 7_000;
const DNS_CHECK_TIMEOUT_MS = 2_000;
const AVAILABILITY_CONCURRENCY = 6;
const SINGLE_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const rdapThrottle = new PerHostThrottle(2, 120);

const UNREGISTERED_WHOIS_RE =
  /\b(?:no match for|not found|domain not found|no entries found|no object found|the queried object does not exist|status:\s*free|status:\s*available|no data found|is free)\b/i;

const REGISTERED_WHOIS_RE =
  /^(?:domain name|registrar|creation date|created|created date|registered on|registry expiry date|expiry date|expiration date|name server|nserver)\s*:/im;

export interface WaybackHistoryInfo {
  status: WaybackStatus;
  firstYear: number | null;
  lastYear: number | null;
  archivedMonths: number;
  capped: boolean;
  totalCaptures?: number;
  redirectRatio?: number | null;
  suspiciousPathCount?: number;
  suspiciousSignals?: string[];
  note: string;
  waybackUrl: string;
}

export interface PreBuyAuditBundle {
  domain: string;
  safety: SafetySummary;
  safeBrowsing: SafeBrowsingResult;
  dnsThreatFilters: DnsThreatFiltersResult;
  history: WaybackHistoryInfo;
  certHistory: CertHistoryInfo;
  verdict: PreBuyVerdict;
  virusTotalUrl: string;
  checkedAt: string;
}

export interface SafetySummary {
  status: ThreatStatus;
  sources: string[];
  feedsChecked?: string[];
  note: string;
}

export interface DomainAvailabilityItem {
  domain: string;
  tld: string;
  isPrimary: boolean;
  availability: AvailabilityState;
  verificationSource: VerificationSource;
  availabilityReason: string;
  registrar: string | null;
  createdAt: string | null;
  expiresAt: string | null;
  ageYears: number | null;
  daysUntilExpiry: number | null;
  history: WaybackHistoryInfo;
  historyPending?: boolean;
  historyLoaded?: boolean;
  safety: SafetySummary;
  googleSearchUrl: string;
  checkedAt: string;
  cached: boolean;
}

export interface AvailabilitySearchResponse {
  query: string;
  mode: 'brand' | 'domain';
  primaryDomain: string;
  results: DomainAvailabilityItem[];
  durationMs: number;
  checkedAt: string;
}

export type AvailabilityStreamEvent =
  | {
      type: 'meta';
      query: string;
      mode: 'brand' | 'domain';
      primaryDomain: string;
      domains: string[];
      startedAt: string;
    }
  | {
      type: 'availability';
      data: DomainAvailabilityItem;
    }
  | {
      type: 'history';
      domain: string;
      history: WaybackHistoryInfo;
    }
  | {
      type: 'prebuy';
      domain: string;
      history: WaybackHistoryInfo;
      safeBrowsing: SafeBrowsingResult;
      dnsThreatFilters: DnsThreatFiltersResult;
      certHistory: CertHistoryInfo;
      verdict: PreBuyVerdict;
    }
  | {
      type: 'done';
      durationMs: number;
    };

export interface ParsedAvailabilityQuery {
  ok: boolean;
  mode?: 'brand' | 'domain';
  normalizedQuery?: string;
  primaryDomain?: string;
  domains?: string[];
  reason?: string;
}

export interface WhoisLookupOutcome {
  kind: 'taken' | 'available' | 'error';
  registrar?: string | null;
  createdAt?: string | null;
  expiresAt?: string | null;
  ageYears?: number | null;
  daysUntilExpiry?: number | null;
}

export type DnsExistenceState = 'has_records' | 'nxdomain' | 'error';

export interface AvailabilityDeps {
  fetcher?: (
    url: string,
    init?: RequestInit
  ) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;
  dnsHasRecords?: (domain: string) => Promise<boolean>;
  dnsCheck?: (domain: string) => Promise<DnsExistenceState>;
  whoisLookup?: (domain: string, signal: AbortSignal) => Promise<WhoisLookupOutcome>;
  threatChecker?: (domain: string) => ThreatLookupResult;
  rdapBaseUrlLookup?: (domain: string) => string | null;
}

interface RdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RdapEntity {
  roles?: string[];
  vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
}

interface RdapResponseShape {
  events?: RdapEvent[];
  entities?: RdapEntity[];
}

export const availabilityCache = new LruCache<string, DomainAvailabilityItem>({
  maxCapacity: AVAILABILITY_CACHE_MAX,
  ttlMs: AVAILABILITY_CACHE_TTL_MS,
  sweepIntervalMs: 5 * 60 * 1000,
});

export const historyCache = new LruCache<string, WaybackHistoryInfo>({
  maxCapacity: AVAILABILITY_CACHE_MAX,
  ttlMs: HISTORY_CACHE_TTL_MS,
  sweepIntervalMs: 5 * 60 * 1000,
});

const inFlightAvailability = new Map<string, Promise<DomainAvailabilityItem>>();
const inFlightHistory = new Map<string, Promise<WaybackHistoryInfo>>();

function extractTld(domain: string): string {
  const idx = domain.lastIndexOf('.');
  return idx === -1 ? '' : domain.slice(idx + 1).toLowerCase();
}

function extractSldFromApex(apex: string): string {
  const idx = apex.indexOf('.');
  return idx === -1 ? apex : apex.slice(0, idx);
}

function extractRdapRegistrar(entities: RdapEntity[] | undefined): string | null {
  if (!Array.isArray(entities)) return null;
  for (const entity of entities) {
    if (!Array.isArray(entity.roles) || !entity.roles.includes('registrar')) continue;
    const vcard = entity.vcardArray?.[1];
    if (!Array.isArray(vcard)) continue;
    for (const item of vcard) {
      if (item[0] === 'fn' && typeof item[3] === 'string' && item[3].trim()) {
        return item[3].trim();
      }
    }
  }
  return null;
}

function stripRawQuery(raw: string): string {
  let cleaned = raw.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split(/[/?#]/)[0] ?? '';
  cleaned = cleaned.replace(/:\d+$/, '');
  cleaned = cleaned.replace(/^www\./, '');
  cleaned = cleaned.replace(/\.+$/, '');
  return cleaned;
}

export function parseAvailabilityQuery(
  raw: string,
  group: AvailabilityGroupId = 'popular'
): ParsedAvailabilityQuery {
  const cleaned = stripRawQuery(raw);
  if (!cleaned) {
    return {
      ok: false,
      reason: 'Enter a brand name (like acme) or domain (like acme.com).',
    };
  }

  if (group !== 'popular') {
    let sld = cleaned;
    if (cleaned.includes('.')) {
      const sanitized = sanitizeDomain(cleaned);
      if (!sanitized.ok || !sanitized.domain) {
        return {
          ok: false,
          reason: sanitized.reason ?? 'Enter a valid domain name like acme.com.',
        };
      }
      sld = extractSldFromApex(normalizeRdapTarget(sanitized.domain));
    }

    if (!SINGLE_LABEL_RE.test(sld)) {
      return {
        ok: false,
        reason: 'Enter a brand name using letters, numbers, or hyphens, or a full domain like acme.com.',
      };
    }

    const domains = AVAILABILITY_GROUPS[group].map((tld) => `${sld}.${tld}`);
    return {
      ok: true,
      mode: 'brand',
      normalizedQuery: sld,
      primaryDomain: domains[0]!,
      domains,
    };
  }

  if (!cleaned.includes('.')) {
    if (!SINGLE_LABEL_RE.test(cleaned)) {
      return {
        ok: false,
        reason: 'Enter a brand name using letters, numbers, or hyphens, or a full domain like acme.com.',
      };
    }

    const domains = CORE_TLDS.map((tld) => `${cleaned}.${tld}`);
    return {
      ok: true,
      mode: 'brand',
      normalizedQuery: cleaned,
      primaryDomain: domains[0]!,
      domains,
    };
  }

  const sanitized = sanitizeDomain(cleaned);
  if (!sanitized.ok || !sanitized.domain) {
    return {
      ok: false,
      reason: sanitized.reason ?? 'Enter a valid domain name like acme.com.',
    };
  }

  const apex = normalizeRdapTarget(sanitized.domain);
  const primaryTld = extractTld(apex);
  const sld = extractSldFromApex(apex);

  const domains: string[] = [apex];
  if (SINGLE_LABEL_RE.test(sld)) {
    for (const tld of CORE_TLDS) {
      if (tld === primaryTld) continue;
      const candidate = `${sld}.${tld}`;
      if (!domains.includes(candidate)) {
        domains.push(candidate);
      }
      if (domains.length >= CORE_TLDS.length) break;
    }
  }

  return {
    ok: true,
    mode: 'domain',
    normalizedQuery: apex,
    primaryDomain: apex,
    domains,
  };
}

async function defaultFetch(
  url: string,
  init?: RequestInit
): Promise<{ ok: boolean; status: number; json(): Promise<unknown> }> {
  const res = await fetch(url, {
    method: init?.method ?? 'GET',
    signal: init?.signal ?? undefined,
    redirect: 'follow',
    headers: {
      'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
      accept: 'application/rdap+json, application/json',
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  return {
    ok: res.ok,
    status: res.status,
    json: () => res.json(),
  };
}

async function withAbortTimeout<T>(
  ms: number,
  fn: (signal: AbortSignal) => Promise<T>
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  timer.unref();
  try {
    return await fn(controller.signal);
  } finally {
    clearTimeout(timer);
  }
}

interface DohJsonResponse {
  Status?: number;
  Answer?: Array<{ name?: string; type?: number; data?: string }>;
}

/**
 * Authoritative 3-state DNS existence check using Cloudflare DoH first,
 * falling back to Node's resolver. Timeouts and errors return 'error'
 * (NEVER collapsed to 'nxdomain' so we never falsely report a domain available).
 */
export async function defaultDnsCheck(domain: string): Promise<DnsExistenceState> {
  try {
    const doh = await withAbortTimeout(DNS_CHECK_TIMEOUT_MS, async (signal) => {
      const res = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=NS`,
        {
          method: 'GET',
          signal,
          headers: {
            accept: 'application/dns-json',
            'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
          },
        }
      );
      if (!res.ok) return null;
      return (await res.json()) as DohJsonResponse;
    });

    if (doh && typeof doh.Status === 'number') {
      if (doh.Status === 3) {
        return 'nxdomain';
      }
      if (doh.Status === 0 && Array.isArray(doh.Answer) && doh.Answer.length > 0) {
        return 'has_records';
      }
      if (doh.Status === 0) {
        // NODATA on NS: check A / MX via Node resolver before assuming anything
        const [hasA, hasMx] = await Promise.all([
          dns.resolve4(domain).then((r) => r.length > 0, () => false),
          dns.resolveMx(domain).then((r) => r.length > 0, () => false),
        ]);
        return hasA || hasMx ? 'has_records' : 'error';
      }
      return 'error';
    }
  } catch {
    // Fall through to Node resolver
  }

  try {
    const ns = await dns.resolveNs(domain);
    if (ns.length > 0) return 'has_records';
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOTFOUND' || code === 'ENODATA') {
      if (code === 'ENOTFOUND') return 'nxdomain';
    }
  }

  return 'error';
}

export async function defaultDnsHasRecords(domain: string): Promise<boolean> {
  return (await defaultDnsCheck(domain)) === 'has_records';
}

export async function queryWhoisAvailability(
  domain: string,
  signal: AbortSignal
): Promise<WhoisLookupOutcome> {
  const host = rdapIndex.getWhoisServer(domain);

  const rawText = await new Promise<string | null>((resolve) => {
    if (signal.aborted) {
      resolve(null);
      return;
    }
    let settled = false;
    let buffer = '';
    const socket = net.createConnection({ host, port: 43 });

    const done = (value: string | null) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      socket.destroy();
      resolve(value);
    };

    const onAbort = () => done(null);
    signal.addEventListener('abort', onAbort, { once: true });
    socket.setTimeout(WHOIS_SUBTIMEOUT_MS, () => done(null));

    socket.once('connect', () => {
      socket.write(`${domain}\r\n`);
    });

    socket.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      if (buffer.length > 64_000) {
        done(buffer);
      }
    });

    socket.once('end', () => done(buffer));
    socket.once('error', () => done(null));
  });

  if (!rawText || rawText.trim().length < 10) {
    return { kind: 'error' };
  }

  if (UNREGISTERED_WHOIS_RE.test(rawText)) {
    return { kind: 'available' };
  }

  if (!REGISTERED_WHOIS_RE.test(rawText)) {
    return { kind: 'error' };
  }

  let createdAt: string | null = null;
  let expiresAt: string | null = null;
  let registrar: string | null = null;

  for (const rawLine of rawText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('%') || line.startsWith('#') || line.startsWith('>>>')) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (!val) continue;

    if (
      !createdAt &&
      (key === 'creation date' ||
        key === 'created' ||
        key === 'registered on' ||
        key === 'created date')
    ) {
      createdAt = parseRegistrationDate(val);
    } else if (
      !expiresAt &&
      (key === 'registry expiry date' ||
        key === 'registrar registration expiration date' ||
        key === 'expiry date' ||
        key === 'expiration date' ||
        key === 'paid-till')
    ) {
      expiresAt = parseRegistrationDate(val);
    } else if (!registrar && key === 'registrar') {
      registrar = val;
    }
  }

  const { ageYears, daysUntilExpiry } = computeAgeAndExpiry(createdAt, expiresAt);
  return {
    kind: 'taken',
    registrar,
    createdAt,
    expiresAt,
    ageYears,
    daysUntilExpiry,
  };
}

const SPAM_PATH_RE =
  /(?:^|[/_\-.?=])(?:casino|poker|blackjack|roulette|slots?|betting|sportsbook|viagra|cialis|levitra|tramadol|kamagra|pharmacy|rx-online|payday-?loan|escort|porn|xxx|hentai|sex-?cam|adult-?dating)(?:$|[/_\-.?&#])/i;

const CJK_ENCODED_RE = /(?:%E[3-9]%[89AB][0-9A-F]%[89AB][0-9A-F]){2,}/i;
const REDIRECT_STATUS_SET = new Set(['301', '302', '303', '307', '308']);

export async function checkWaybackHistory(
  domain: string,
  fetcher: NonNullable<AvailabilityDeps['fetcher']> = defaultFetch
): Promise<WaybackHistoryInfo> {
  const waybackUrl = `https://web.archive.org/web/*/${encodeURIComponent(domain)}`;
  const cdxUrl =
    `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}` +
    `&output=json&fl=timestamp,original,statuscode&collapse=timestamp:6&limit=100`;

  try {
    const data = await withAbortTimeout(WAYBACK_SUBTIMEOUT_MS, async (signal) => {
      const headers = {
        accept: 'application/json',
        'user-agent': 'Mozilla/5.0 (compatible; domainschecker.net/1.0; +https://domainschecker.net)',
      };
      let res = await fetcher(cdxUrl, {
        method: 'GET',
        signal,
        headers,
      });
      if (!res.ok && res.status >= 500 && !signal.aborted) {
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, 350);
          timer.unref();
        });
        if (!signal.aborted) {
          res = await fetcher(cdxUrl, {
            method: 'GET',
            signal,
            headers,
          });
        }
      }
      if (!res.ok) {
        return null;
      }
      return await res.json();
    });

    if (!Array.isArray(data)) {
      return {
        status: 'unavailable',
        firstYear: null,
        lastYear: null,
        archivedMonths: 0,
        capped: false,
        note: 'Wayback Machine did not respond in time. Open the link directly to check.',
        waybackUrl,
      };
    }

    const timestamps: string[] = [];
    const monthBuckets = new Set<string>();
    let hasExtendedColumns = false;
    let statusKnownCount = 0;
    let redirectCount = 0;
    let suspiciousPathCount = 0;
    let spamKeywordHits = 0;
    let cjkDoorwayHits = 0;

    for (const row of data) {
      if (!Array.isArray(row) || typeof row[0] !== 'string') continue;
      const val = row[0].trim();
      if (!/^\d{4,14}$/.test(val)) continue;
      timestamps.push(val);
      monthBuckets.add(val.slice(0, 6));

      if (row.length >= 2) {
        hasExtendedColumns = true;
      }

      const origUrl = typeof row[1] === 'string' ? row[1].trim() : '';
      if (origUrl) {
        const hitKeyword = SPAM_PATH_RE.test(origUrl);
        const hitCjk = CJK_ENCODED_RE.test(origUrl);
        if (hitKeyword || hitCjk) {
          suspiciousPathCount++;
          if (hitKeyword) spamKeywordHits++;
          if (hitCjk) cjkDoorwayHits++;
        }
      }

      const statusCode = typeof row[2] === 'string' ? row[2].trim() : '';
      if (/^\d{3}$/.test(statusCode)) {
        statusKnownCount++;
        if (REDIRECT_STATUS_SET.has(statusCode)) {
          redirectCount++;
        }
      }
    }

    if (timestamps.length === 0) {
      return {
        status: 'none',
        firstYear: null,
        lastYear: null,
        archivedMonths: 0,
        capped: false,
        totalCaptures: 0,
        redirectRatio: null,
        suspiciousPathCount: 0,
        suspiciousSignals: [],
        note: 'No pages archived in Wayback Machine. (Does not guarantee zero past use.)',
        waybackUrl,
      };
    }

    const years = timestamps
      .map((ts) => Number.parseInt(ts.slice(0, 4), 10))
      .filter((y) => Number.isFinite(y) && y >= 1995 && y <= 2100);
    const firstYear = years.length > 0 ? Math.min(...years) : null;
    const lastYear = years.length > 0 ? Math.max(...years) : null;
    const totalCaptures = timestamps.length;
    const archivedMonths = hasExtendedColumns ? monthBuckets.size : totalCaptures;
    const capped = totalCaptures >= 100;
    const redirectRatio =
      statusKnownCount >= 5 ? Math.round((redirectCount / statusKnownCount) * 100) / 100 : null;

    const suspiciousSignals: string[] = [];
    if (spamKeywordHits > 0) {
      suspiciousSignals.push(
        `${spamKeywordHits} archived ${spamKeywordHits === 1 ? 'URL' : 'URLs'} matched spam, casino, pharma, or adult path patterns.`
      );
    }
    if (cjkDoorwayHits > 0) {
      suspiciousSignals.push(
        `${cjkDoorwayHits} archived ${cjkDoorwayHits === 1 ? 'URL' : 'URLs'} contained encoded CJK doorway path sequences.`
      );
    }
    if (redirectRatio !== null && redirectRatio >= 0.65) {
      suspiciousSignals.push(
        `${Math.round(redirectRatio * 100)}% of sampled captures were HTTP 301/302/307/308 redirects.`
      );
    }

    const countLabel = capped
      ? `100+ archived captures (${archivedMonths} months)`
      : `${totalCaptures} archived ${totalCaptures === 1 ? 'capture' : 'captures'} (${archivedMonths} ${archivedMonths === 1 ? 'month' : 'months'})`;

    const rangeLabel =
      firstYear !== null && lastYear !== null
        ? firstYear === lastYear
          ? `${firstYear}`
          : `${firstYear} to ${lastYear}`
        : 'past dates';

    return {
      status: 'found',
      firstYear,
      lastYear,
      archivedMonths,
      capped,
      totalCaptures,
      redirectRatio,
      suspiciousPathCount,
      suspiciousSignals,
      note:
        suspiciousSignals.length > 0
          ? `Archived from ${rangeLabel} (${countLabel}). ${suspiciousSignals[0]}`
          : `Archived from ${rangeLabel} (${countLabel}).`,
      waybackUrl,
    };
  } catch {
    return {
      status: 'unavailable',
      firstYear: null,
      lastYear: null,
      archivedMonths: 0,
      capped: false,
      note: 'Wayback Machine did not respond in time. Open the link directly to check.',
      waybackUrl,
    };
  }
}

function makePendingHistory(domain: string): WaybackHistoryInfo {
  return {
    status: 'unavailable',
    firstYear: null,
    lastYear: null,
    archivedMonths: 0,
    capped: false,
    note: 'Checking Wayback Machine...',
    waybackUrl: `https://web.archive.org/web/*/${encodeURIComponent(domain)}`,
  };
}

function makeDeferredHistory(domain: string): WaybackHistoryInfo {
  return {
    status: 'unavailable',
    firstYear: null,
    lastYear: null,
    archivedMonths: 0,
    capped: false,
    note: 'Select this domain to check Wayback Machine history.',
    waybackUrl: `https://web.archive.org/web/*/${encodeURIComponent(domain)}`,
  };
}

function buildSafetySummary(lookup: ThreatLookupResult): SafetySummary {
  if (lookup.listed) {
    const sources = lookup.sources.length > 0 ? lookup.sources : ['public safety feed'];
    return {
      status: 'flagged',
      sources,
      feedsChecked: lookup.feedsChecked,
      note: `Flagged on ${sources.join(', ')}.`,
    };
  }
  if (!lookup.loaded) {
    return {
      status: 'unavailable',
      sources: [],
      feedsChecked: [],
      note: 'Public safety lists are still loading.',
    };
  }
  return {
    status: 'clean',
    sources: [],
    feedsChecked: lookup.feedsChecked,
    note: 'Not listed on URLhaus or OpenPhish.',
  };
}

interface CoreAvailabilityResult {
  availability: AvailabilityState;
  verificationSource: VerificationSource;
  availabilityReason: string;
  registrar: string | null;
  createdAt: string | null;
  expiresAt: string | null;
  ageYears: number | null;
  daysUntilExpiry: number | null;
}

async function resolveCoreAvailability(
  domain: string,
  deps: AvailabilityDeps | undefined
): Promise<CoreAvailabilityResult> {
  const fetcher = deps?.fetcher ?? defaultFetch;
  const checkDnsState: (d: string) => Promise<DnsExistenceState> =
    deps?.dnsCheck ??
    (deps?.dnsHasRecords
      ? async (d: string) => ((await deps.dnsHasRecords!(d)) ? 'has_records' : 'nxdomain')
      : defaultDnsCheck);
  const whoisLookup = deps?.whoisLookup ?? queryWhoisAvailability;
  const getRdapBase = deps?.rdapBaseUrlLookup ?? ((d: string) => rdapIndex.getRdapBaseUrl(d));
  const rdapBaseUrl = getRdapBase(domain);

  // 1. Primary authentic source: Official IANA RDAP
  if (rdapBaseUrl) {
    let rdapHost = 'rdap-default';
    try {
      rdapHost = new URL(rdapBaseUrl).hostname.toLowerCase();
    } catch {
      // keep default key
    }

    try {
      const rdapResult = await withAbortTimeout(RDAP_QUEUE_CEILING_MS, async (queueSignal) => {
        const execute = async () =>
          withAbortTimeout(RDAP_SUBTIMEOUT_MS, async (reqSignal) => {
            const res = await fetcher(`${rdapBaseUrl}domain/${encodeURIComponent(domain)}`, {
              method: 'GET',
              signal: reqSignal,
              headers: { accept: 'application/rdap+json, application/json' },
            });

            if (res.status === 200) {
              const data = (await res.json()) as RdapResponseShape;
              let createdAt: string | null = null;
              let expiresAt: string | null = null;
              for (const ev of data.events ?? []) {
                const action = ev.eventAction?.toLowerCase();
                if (action === 'registration') createdAt = parseRegistrationDate(ev.eventDate);
                else if (action === 'expiration') expiresAt = parseRegistrationDate(ev.eventDate);
              }
              const registrar = extractRdapRegistrar(data.entities);
              const { ageYears, daysUntilExpiry } = computeAgeAndExpiry(createdAt, expiresAt);
              return {
                kind: 'taken' as const,
                registrar,
                createdAt,
                expiresAt,
                ageYears,
                daysUntilExpiry,
              };
            }

            if (res.status === 404) {
              return { kind: 'not_found' as const };
            }

            return { kind: 'error' as const };
          });

        return deps?.fetcher ? await execute() : await rdapThrottle.run(rdapHost, queueSignal, execute);
      });

      if (rdapResult.kind === 'taken') {
        return {
          availability: 'taken',
          verificationSource: 'RDAP',
          availabilityReason: rdapResult.registrar
            ? `Registered with ${rdapResult.registrar}.`
            : 'Registered in official RDAP records.',
          registrar: rdapResult.registrar,
          createdAt: rdapResult.createdAt,
          expiresAt: rdapResult.expiresAt,
          ageYears: rdapResult.ageYears,
          daysUntilExpiry: rdapResult.daysUntilExpiry,
        };
      }

      if (rdapResult.kind === 'not_found') {
        const dnsState = await checkDnsState(domain);
        if (dnsState === 'has_records') {
          return {
            availability: 'taken',
            verificationSource: 'DNS',
            availabilityReason: 'Active DNS records found (registry RDAP may be delayed).',
            registrar: null,
            createdAt: null,
            expiresAt: null,
            ageYears: null,
            daysUntilExpiry: null,
          };
        }
        if (dnsState === 'nxdomain') {
          return {
            availability: 'available',
            verificationSource: 'RDAP',
            availabilityReason: 'Verified via official RDAP (no record) and live DNS (NXDOMAIN).',
            registrar: null,
            createdAt: null,
            expiresAt: null,
            ageYears: null,
            daysUntilExpiry: null,
          };
        }
        // DNS timed out or errored: never claim available on unconfirmed DNS
        return {
          availability: 'unknown',
          verificationSource: 'NONE',
          availabilityReason: 'RDAP returned no record, but DNS could not confirm. Verify at a registrar.',
          registrar: null,
          createdAt: null,
          expiresAt: null,
          ageYears: null,
          daysUntilExpiry: null,
        };
      }
    } catch {
      // Fall through to Port 43 WHOIS fallback
    }
  }

  // 2. Secondary authentic source: Registry Port 43 WHOIS fallback
  try {
    const whoisResult = await withAbortTimeout(WHOIS_SUBTIMEOUT_MS, (signal) =>
      whoisLookup(domain, signal)
    );

    if (whoisResult.kind === 'taken') {
      return {
        availability: 'taken',
        verificationSource: 'WHOIS',
        availabilityReason: whoisResult.registrar
          ? `Registered with ${whoisResult.registrar}.`
          : 'Registered according to registry WHOIS.',
        registrar: whoisResult.registrar ?? null,
        createdAt: whoisResult.createdAt ?? null,
        expiresAt: whoisResult.expiresAt ?? null,
        ageYears: whoisResult.ageYears ?? null,
        daysUntilExpiry: whoisResult.daysUntilExpiry ?? null,
      };
    }

    if (whoisResult.kind === 'available') {
      const dnsState = await checkDnsState(domain);
      if (dnsState === 'has_records') {
        return {
          availability: 'taken',
          verificationSource: 'DNS',
          availabilityReason: 'Active DNS records found (registry WHOIS may be delayed).',
          registrar: null,
          createdAt: null,
          expiresAt: null,
          ageYears: null,
          daysUntilExpiry: null,
        };
      }
      if (dnsState === 'nxdomain') {
        return {
          availability: 'available',
          verificationSource: 'WHOIS',
          availabilityReason: 'Verified via registry WHOIS (no match) and live DNS (NXDOMAIN).',
          registrar: null,
          createdAt: null,
          expiresAt: null,
          ageYears: null,
          daysUntilExpiry: null,
        };
      }
      return {
        availability: 'unknown',
        verificationSource: 'NONE',
        availabilityReason: 'WHOIS reported no match, but DNS could not confirm. Verify at a registrar.',
        registrar: null,
        createdAt: null,
        expiresAt: null,
        ageYears: null,
        daysUntilExpiry: null,
      };
    }
  } catch {
    // Fall through to DNS confirmation
  }

  // 3. Final factual fallback: DNS only confirms TAKEN, never guesses AVAILABLE
  const dnsState = await checkDnsState(domain);
  if (dnsState === 'has_records') {
    return {
      availability: 'taken',
      verificationSource: 'DNS',
      availabilityReason: rdapBaseUrl
        ? 'Active DNS records found. Registry did not confirm RDAP/WHOIS.'
        : 'Active DNS records found. Registry does not publish public RDAP.',
      registrar: null,
      createdAt: null,
      expiresAt: null,
      ageYears: null,
      daysUntilExpiry: null,
    };
  }

  return {
    availability: 'unknown',
    verificationSource: 'NONE',
    availabilityReason: 'Registry did not confirm status. Verify at a registrar.',
    registrar: null,
    createdAt: null,
    expiresAt: null,
    ageYears: null,
    daysUntilExpiry: null,
  };
}

export async function checkFastAvailability(
  domain: string,
  options?: { isPrimary?: boolean; deps?: AvailabilityDeps }
): Promise<DomainAvailabilityItem> {
  const threatChecker = options?.deps?.threatChecker ?? ((d: string) => threatIntel.check(d));

  const useSingleflight = !options?.deps;
  if (useSingleflight) {
    const existing = inFlightAvailability.get(domain);
    if (existing) {
      const shared = await existing;
      return { ...shared, isPrimary: Boolean(options?.isPrimary), cached: true };
    }
  }

  const run = async (): Promise<DomainAvailabilityItem> => {
    const checkedAt = new Date().toISOString();
    const googleSearchUrl = `https://www.google.com/search?q=site:${encodeURIComponent(domain)}`;
    const safety = buildSafetySummary(threatChecker(domain));
    const core = await resolveCoreAvailability(domain, options?.deps);

    return {
      domain,
      tld: extractTld(domain),
      isPrimary: Boolean(options?.isPrimary),
      availability: core.availability,
      verificationSource: core.verificationSource,
      availabilityReason: core.availabilityReason,
      registrar: core.registrar,
      createdAt: core.createdAt,
      expiresAt: core.expiresAt,
      ageYears: core.ageYears,
      daysUntilExpiry: core.daysUntilExpiry,
      history: options?.isPrimary ? makePendingHistory(domain) : makeDeferredHistory(domain),
      historyPending: Boolean(options?.isPrimary),
      historyLoaded: false,
      safety,
      googleSearchUrl,
      checkedAt,
      cached: false,
    };
  };

  if (!useSingleflight) {
    return await run();
  }

  const promise = run().finally(() => {
    inFlightAvailability.delete(domain);
  });
  inFlightAvailability.set(domain, promise);
  return await promise;
}

function fetchHistorySingleflight(
  domain: string,
  fetcher?: AvailabilityDeps['fetcher']
): Promise<WaybackHistoryInfo> {
  if (fetcher) {
    return checkWaybackHistory(domain, fetcher);
  }
  const cached = historyCache.get(domain);
  if (cached) return Promise.resolve(cached);

  const existing = inFlightHistory.get(domain);
  if (existing) return existing;
  const promise = checkWaybackHistory(domain)
    .then((result) => {
      if (result.status !== 'unavailable') {
        historyCache.set(domain, result);
      }
      return result;
    })
    .finally(() => {
      inFlightHistory.delete(domain);
    });
  inFlightHistory.set(domain, promise);
  return promise;
}

export function isHistoryCached(domain: string): boolean {
  return historyCache.get(domain) !== undefined;
}

export async function lookupDomainHistory(
  domain: string,
  options?: { bypassCache?: boolean; fetcher?: AvailabilityDeps['fetcher'] }
): Promise<{ domain: string; history: WaybackHistoryInfo; cached: boolean }> {
  if (!options?.bypassCache && !options?.fetcher) {
    const cached = historyCache.get(domain);
    if (cached) {
      return { domain, history: cached, cached: true };
    }
  }
  const history = await fetchHistorySingleflight(domain, options?.fetcher);
  return { domain, history, cached: false };
}

export async function runPreBuyAudit(
  domain: string,
  options?: {
    bypassCache?: boolean;
    deps?: Pick<AvailabilityDeps, 'fetcher' | 'threatChecker'>;
  }
): Promise<PreBuyAuditBundle> {
  const threatChecker = options?.deps?.threatChecker ?? ((d: string) => threatIntel.check(d));

  const [, historyRes, sbResult, dnsFilterResult, certHistory] = await Promise.all([
    options?.deps?.threatChecker ? Promise.resolve() : threatIntel.waitForReady(2_500),
    lookupDomainHistory(domain, {
      bypassCache: options?.bypassCache,
      fetcher: options?.deps?.fetcher,
    }),
    safeBrowsing.check(domain),
    checkDnsThreatFilters(domain),
    checkCertHistory(domain),
  ]);

  const safety = buildSafetySummary(threatChecker(domain));

  const verdict = computePreBuyVerdict({
    safety,
    safeBrowsing: sbResult,
    dnsThreatFilters: dnsFilterResult,
    history: historyRes.history,
    certHistory,
  });

  return {
    domain,
    safety,
    safeBrowsing: sbResult,
    dnsThreatFilters: dnsFilterResult,
    history: historyRes.history,
    certHistory,
    verdict,
    virusTotalUrl: `https://www.virustotal.com/gui/domain/${encodeURIComponent(domain)}`,
    checkedAt: new Date().toISOString(),
  };
}

export async function checkSingleAvailability(
  domain: string,
  options?: { isPrimary?: boolean; deps?: AvailabilityDeps }
): Promise<DomainAvailabilityItem> {
  const [fast, history] = await Promise.all([
    checkFastAvailability(domain, options),
    fetchHistorySingleflight(domain, options?.deps?.fetcher),
  ]);

  return {
    ...fast,
    history,
    historyPending: false,
    historyLoaded: true,
  };
}

export async function streamAvailabilitySearch(
  parsed: Required<Pick<ParsedAvailabilityQuery, 'mode' | 'normalizedQuery' | 'primaryDomain' | 'domains'>>,
  writeEvent: (event: AvailabilityStreamEvent) => void,
  options?: { bypassCache?: boolean; deps?: AvailabilityDeps; skipPrimaryHistory?: boolean }
): Promise<void> {
  const started = performance.now();

  writeEvent({
    type: 'meta',
    query: parsed.normalizedQuery,
    mode: parsed.mode,
    primaryDomain: parsed.primaryDomain,
    domains: parsed.domains,
    startedAt: new Date().toISOString(),
  });

  let primaryNeedsHistory = false;

  // Phase 1: Stream authentic availability immediately for all extensions (no waiting on Wayback)
  await runWorkerPool(parsed.domains, AVAILABILITY_CONCURRENCY, async (domain) => {
    const isPrimary = !options?.skipPrimaryHistory && domain === parsed.primaryDomain;
    const cachedHistory = !options?.bypassCache && !options?.deps ? historyCache.get(domain) : undefined;

    if (!options?.bypassCache) {
      const cached = availabilityCache.get(domain);
      if (cached) {
        if (cachedHistory) {
          const item: DomainAvailabilityItem = {
            ...cached,
            isPrimary,
            cached: true,
            history: cachedHistory,
            historyPending: false,
            historyLoaded: true,
          };
          writeEvent({ type: 'availability', data: item });
          return item;
        }
        if (isPrimary) {
          primaryNeedsHistory = true;
          const item: DomainAvailabilityItem = {
            ...cached,
            isPrimary,
            cached: true,
            history: makePendingHistory(domain),
            historyPending: true,
            historyLoaded: false,
          };
          writeEvent({ type: 'availability', data: item });
          return item;
        }
        const item: DomainAvailabilityItem = {
          ...cached,
          isPrimary,
          cached: true,
          history: makeDeferredHistory(domain),
          historyPending: false,
          historyLoaded: false,
        };
        writeEvent({ type: 'availability', data: item });
        return item;
      }
    }

    const fast = await checkFastAvailability(domain, {
      isPrimary,
      deps: options?.deps,
    });

    if (!options?.deps) {
      availabilityCache.set(domain, {
        ...fast,
        isPrimary: false,
        history: makeDeferredHistory(domain),
        historyPending: false,
        historyLoaded: false,
      });
    }

    if (cachedHistory) {
      const enriched: DomainAvailabilityItem = {
        ...fast,
        history: cachedHistory,
        historyPending: false,
        historyLoaded: true,
      };
      writeEvent({ type: 'availability', data: enriched });
      return enriched;
    }

    if (isPrimary) {
      primaryNeedsHistory = true;
      writeEvent({
        type: 'availability',
        data: {
          ...fast,
          history: makePendingHistory(domain),
          historyPending: true,
          historyLoaded: false,
        },
      });
      return fast;
    }

    writeEvent({
      type: 'availability',
      data: {
        ...fast,
        history: makeDeferredHistory(domain),
        historyPending: false,
        historyLoaded: false,
      },
    });
    return fast;
  });

  // Phase 2: Auto-fetch Pre-Buy Risk & Reputation bundle ONLY for the primary domain
  // (never consumes Google Web Risk quota on secondary TLD tiles)
  if (primaryNeedsHistory) {
    if (options?.deps) {
      const history = await fetchHistorySingleflight(parsed.primaryDomain, options.deps.fetcher);
      writeEvent({ type: 'history', domain: parsed.primaryDomain, history });
    } else {
      const prebuy = await runPreBuyAudit(parsed.primaryDomain, {
        bypassCache: options?.bypassCache,
      });
      writeEvent({ type: 'history', domain: parsed.primaryDomain, history: prebuy.history });
      writeEvent({
        type: 'prebuy',
        domain: parsed.primaryDomain,
        history: prebuy.history,
        safeBrowsing: prebuy.safeBrowsing,
        dnsThreatFilters: prebuy.dnsThreatFilters,
        certHistory: prebuy.certHistory,
        verdict: prebuy.verdict,
      });
    }
  }

  writeEvent({
    type: 'done',
    durationMs: Math.round(performance.now() - started),
  });
}

export async function runAvailabilitySearch(
  parsed: Required<Pick<ParsedAvailabilityQuery, 'mode' | 'normalizedQuery' | 'primaryDomain' | 'domains'>>,
  options?: { bypassCache?: boolean; deps?: AvailabilityDeps; skipPrimaryHistory?: boolean }
): Promise<AvailabilitySearchResponse> {
  const started = performance.now();
  const checkedAt = new Date().toISOString();

  const items = await runWorkerPool(parsed.domains, AVAILABILITY_CONCURRENCY, async (domain) => {
    const isPrimary = !options?.skipPrimaryHistory && domain === parsed.primaryDomain;
    const cachedHistory = !options?.bypassCache && !options?.deps ? historyCache.get(domain) : undefined;

    if (!options?.bypassCache) {
      const cached = availabilityCache.get(domain);
      if (cached) {
        if (cachedHistory) {
          return {
            ...cached,
            isPrimary,
            cached: true,
            history: cachedHistory,
            historyPending: false,
            historyLoaded: true,
          };
        }
        if (isPrimary) {
          const history = await fetchHistorySingleflight(domain, options?.deps?.fetcher);
          return {
            ...cached,
            isPrimary,
            cached: true,
            history,
            historyPending: false,
            historyLoaded: true,
          };
        }
        return {
          ...cached,
          isPrimary,
          cached: true,
          history: makeDeferredHistory(domain),
          historyPending: false,
          historyLoaded: false,
        };
      }
    }

    const fast = await checkFastAvailability(domain, {
      isPrimary,
      deps: options?.deps,
    });
    if (!options?.deps) {
      availabilityCache.set(domain, {
        ...fast,
        isPrimary: false,
        history: makeDeferredHistory(domain),
        historyPending: false,
        historyLoaded: false,
      });
    }

    if (cachedHistory) {
      return {
        ...fast,
        history: cachedHistory,
        historyPending: false,
        historyLoaded: true,
      };
    }

    if (isPrimary) {
      const history = await fetchHistorySingleflight(domain, options?.deps?.fetcher);
      return {
        ...fast,
        history,
        historyPending: false,
        historyLoaded: true,
      };
    }

    return {
      ...fast,
      history: makeDeferredHistory(domain),
      historyPending: false,
      historyLoaded: false,
    };
  });

  return {
    query: parsed.normalizedQuery,
    mode: parsed.mode,
    primaryDomain: parsed.primaryDomain,
    results: items,
    durationMs: Math.round(performance.now() - started),
    checkedAt,
  };
}

export function areAllAvailabilityDomainsCached(domains: readonly string[]): boolean {
  return domains.length > 0 && domains.every((d) => availabilityCache.get(d) !== undefined);
}
