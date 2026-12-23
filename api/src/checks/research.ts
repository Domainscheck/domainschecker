import dns from 'node:dns/promises';
import { fetch } from 'undici';
import { LruCache } from '../dsa/lruCache.js';
import { sanitizeDomain } from '../dsa/sanitizer.js';
import { runWorkerPool } from '../dsa/workerPool.js';
import { detectPrimaryMailProvider } from '../data/mxProviders.js';
import { rdapIndex } from '../data/rdapIndex.js';
import { safeBrowsing, type SafeBrowsingResult } from '../data/safeBrowsing.js';
import { isPrivateOrReservedIp, pinnedRequest } from '../utils/networkGuard.js';
import {
  checkFastAvailability,
  lookupDomainHistory,
  type AvailabilityState,
  type SafetySummary,
  type ThreatStatus,
  type VerificationSource,
  type WaybackHistoryInfo,
} from './availability.js';
import { checkCertHistory, type CertHistoryInfo } from './certHistory.js';
import { checkDnsThreatFilters, type DnsThreatFiltersResult } from './dnsThreatFilters.js';
import { computePreBuyVerdict, type PreBuyVerdict } from './preBuyVerdict.js';
import { checkRdap, normalizeRdapTarget } from './rdap.js';

const RESEARCH_CACHE_MAX = 1_000;
const RESEARCH_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const PREVIEW_TIMEOUT_MS = 5_000;
const PREVIEW_MAX_BYTES = 180 * 1024;
const PREVIEW_MAX_REDIRECTS = 3;
const ALT_CONCURRENCY = 4;
const SINGLE_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const RESEARCH_SIBLING_TLDS = ['com', 'net', 'org', 'io', 'ai', 'co', 'dev', 'app'] as const;

const COMMON_GOOD_TLDS = new Set([
  'com',
  'net',
  'org',
  'io',
  'ai',
  'co',
  'dev',
  'app',
  'uk',
  'ca',
  'au',
  'in',
  'me',
  'cloud',
]);

const HIGH_TRUST_TLDS = new Set(['com', 'org', 'io', 'ai', 'dev', 'app']);

export interface SitePreviewInfo {
  reachable: boolean;
  statusCode: number | null;
  finalUrl: string | null;
  title: string | null;
  siteName: string | null;
  description: string | null;
  image: string | null;
  favicon: string | null;
  note: string;
}

export interface DomainNameScore {
  overall: number;
  label: 'Strong' | 'Good' | 'Fair' | 'Weak';
  breakdown: {
    brandable: number;
    pronunciation: number;
    extension: number;
    cleanliness: number;
  };
  note: string;
}

export interface AlternativeDomainItem {
  domain: string;
  tld: string;
  availability: AvailabilityState;
  verificationSource: VerificationSource;
  registrar: string | null;
}

export interface ResearchDnsSummary {
  ns: string[];
  mxHosts: string[];
  mailProvider: string | null;
  dnssec: 'signed' | 'unsigned' | 'unknown';
}

export interface ResearchRegistrationInfo {
  registrar: string | null;
  createdAt: string | null;
  expiresAt: string | null;
  updatedAt: string | null;
  ageYears: number | null;
  daysUntilExpiry: number | null;
  eppStatus: string[];
  source: 'RDAP' | 'WHOIS' | 'DNS' | 'NONE';
  rdapUrl: string | null;
  whoisServer: string | null;
}

export interface DomainResearchResult {
  domain: string;
  sld: string;
  tld: string;
  checkedAt: string;
  cached: boolean;
  availability: AvailabilityState;
  verificationSource: VerificationSource;
  availabilityReason: string;
  registration: ResearchRegistrationInfo;
  history: WaybackHistoryInfo;
  safety: SafetySummary;
  safeBrowsing?: SafeBrowsingResult;
  dnsThreatFilters?: DnsThreatFiltersResult;
  certHistory?: CertHistoryInfo;
  preBuyVerdict?: PreBuyVerdict;
  dns: ResearchDnsSummary;
  preview: SitePreviewInfo;
  nameScore: DomainNameScore;
  alternatives: AlternativeDomainItem[];
  extensions: AlternativeDomainItem[];
  googleSearchUrl: string;
}

export const researchCache = new LruCache<string, DomainResearchResult>({
  maxCapacity: RESEARCH_CACHE_MAX,
  ttlMs: RESEARCH_CACHE_TTL_MS,
  sweepIntervalMs: 5 * 60 * 1000,
});

const inFlightResearch = new Map<string, Promise<DomainResearchResult>>();

function decodeHtmlEntities(raw: string): string {
  return raw
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&#(\d+);/g, (_m, dec) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    })
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    })
    .replace(/\s+/g, ' ')
    .trim();
}

function extractAttr(tag: string, attrName: string): string | null {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`' + `]+))`, 'i');
  const m = re.exec(tag);
  if (!m) return null;
  const val = (m[1] ?? m[2] ?? m[3] ?? '').trim();
  return val ? decodeHtmlEntities(val) : null;
}

function resolveAbsoluteHttpUrl(rawUrl: string | null, baseUrl: string): string | null {
  if (!rawUrl) return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || /^data:/i.test(trimmed) || /^javascript:/i.test(trimmed)) return null;
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return null;
    return resolved.toString();
  } catch {
    return null;
  }
}

export function parseHtmlPreviewMetadata(
  html: string,
  finalUrl: string
): Pick<SitePreviewInfo, 'title' | 'siteName' | 'description' | 'image' | 'favicon'> {
  const headMatch = /<head\b[^>]*>([\s\S]*?)<\/head>/i.exec(html);
  const section = headMatch?.[1] ?? html.slice(0, 60_000);

  const metaTags = section.match(/<meta\b[^>]*>/gi) ?? [];
  const metaMap = new Map<string, string>();
  for (const tag of metaTags) {
    const key = (extractAttr(tag, 'property') ?? extractAttr(tag, 'name') ?? '').toLowerCase();
    const content = extractAttr(tag, 'content');
    if (key && content && !metaMap.has(key)) {
      metaMap.set(key, content);
    }
  }

  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(section);
  const htmlTitle = titleMatch?.[1] ? decodeHtmlEntities(titleMatch[1].replace(/<[^>]+>/g, '')) : null;

  let fallbackHost: string | null = null;
  let origin: string | null = null;
  try {
    const u = new URL(finalUrl);
    fallbackHost = u.hostname.replace(/^www\./i, '');
    origin = u.origin;
  } catch {
    // ignore
  }

  const title = (metaMap.get('og:title') ?? htmlTitle ?? metaMap.get('twitter:title') ?? null)?.slice(0, 140) ?? null;
  const siteName = (metaMap.get('og:site_name') ?? fallbackHost ?? null)?.slice(0, 80) ?? null;
  const description =
    (
      metaMap.get('og:description') ??
      metaMap.get('description') ??
      metaMap.get('twitter:description') ??
      null
    )?.slice(0, 260) ?? null;

  const rawImage = metaMap.get('og:image') ?? metaMap.get('twitter:image') ?? metaMap.get('twitter:image:src') ?? null;
  const image = resolveAbsoluteHttpUrl(rawImage, finalUrl);

  const linkTags = section.match(/<link\b[^>]*>/gi) ?? [];
  let rawFavicon: string | null = null;
  for (const tag of linkTags) {
    const rel = (extractAttr(tag, 'rel') ?? '').toLowerCase();
    if (!/\b(?:icon|apple-touch-icon)\b/.test(rel)) continue;
    const href = extractAttr(tag, 'href');
    if (href) {
      rawFavicon = href;
      if (/\bicon\b/.test(rel) && !/apple-touch/.test(rel)) break;
    }
  }
  const favicon =
    resolveAbsoluteHttpUrl(rawFavicon, finalUrl) ?? (origin ? `${origin}/favicon.ico` : null);

  return { title, siteName, description, image, favicon };
}

interface DohJsonAnswer {
  type?: number;
  data?: string;
}

interface DohJsonResponse {
  Status?: number;
  Answer?: DohJsonAnswer[];
}

async function queryDohAnswers(
  name: string,
  rrtype: 'A' | 'AAAA' | 'NS' | 'MX' | 'DS',
  expectedTypeNum: number,
  timeoutMs = 2_000
): Promise<{ ok: boolean; status: number; records: string[] }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref();
  try {
    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${rrtype}`,
      {
        method: 'GET',
        signal: controller.signal,
        headers: {
          accept: 'application/dns-json',
          'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
        },
      }
    );
    if (!res.ok) return { ok: false, status: -1, records: [] };
    const data = (await res.json()) as DohJsonResponse;
    const status = typeof data.Status === 'number' ? data.Status : -1;
    const records = Array.isArray(data.Answer)
      ? data.Answer.filter((a) => a.type === expectedTypeNum && typeof a.data === 'string')
          .map((a) => a.data!.trim())
          .filter(Boolean)
      : [];
    return { ok: true, status, records };
  } catch {
    return { ok: false, status: -1, records: [] };
  } finally {
    clearTimeout(timer);
  }
}

async function resolveSafePublicIp(hostname: string): Promise<string | null> {
  const cleanHost = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!cleanHost) return null;

  let [v4, v6] = await Promise.all([
    dns.resolve4(cleanHost).catch(() => [] as string[]),
    dns.resolve6(cleanHost).catch(() => [] as string[]),
  ]);

  if (v4.length === 0 && v6.length === 0) {
    const [doh4, doh6] = await Promise.all([
      queryDohAnswers(cleanHost, 'A', 1, 2_000),
      queryDohAnswers(cleanHost, 'AAAA', 28, 2_000),
    ]);
    v4 = doh4.records;
    v6 = doh6.records;
  }

  const all = [...v4, ...v6];
  if (all.length === 0) return null;
  if (all.some((ip) => isPrivateOrReservedIp(ip))) {
    return null;
  }
  return v4[0] ?? v6[0] ?? null;
}

async function readPreviewHead(body: AsyncIterable<Uint8Array>): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of body) {
    const buf = Buffer.from(chunk);
    total += buf.length;
    if (total > PREVIEW_MAX_BYTES) {
      const keep = buf.subarray(0, Math.max(0, buf.length - (total - PREVIEW_MAX_BYTES)));
      if (keep.length > 0) chunks.push(keep);
      break;
    }
    chunks.push(buf);
    if (total > 2048) {
      const partial = Buffer.concat(chunks).toString('utf8');
      if (/<\/head>/i.test(partial)) {
        return partial;
      }
    }
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function tryFetchPreviewFromUrl(
  startUrl: string,
  signal: AbortSignal
): Promise<SitePreviewInfo | null> {
  let currentUrl = startUrl;
  const visited = new Set<string>();

  for (let hop = 0; hop <= PREVIEW_MAX_REDIRECTS; hop++) {
    if (visited.has(currentUrl) || signal.aborted) return null;
    visited.add(currentUrl);

    let parsed: URL;
    try {
      parsed = new URL(currentUrl);
    } catch {
      return null;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;

    const ip = await resolveSafePublicIp(parsed.hostname);
    if (!ip) return null;

    const res = await pinnedRequest(currentUrl, ip, {
      method: 'GET',
      signal,
      connectTimeout: 2_000,
      headersTimeout: 2_500,
      bodyTimeout: 2_000,
      headers: {
        'user-agent': 'Mozilla/5.0 (compatible; domainschecker.net/1.0; +https://domainschecker.net)',
        accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
        'accept-language': 'en-US,en;q=0.8',
      },
    });

    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
      const loc = Array.isArray(res.headers.location) ? res.headers.location[0] : res.headers.location;
      if (typeof (res.body as { destroy?: () => void }).destroy === 'function') {
        (res.body as { destroy: () => void }).destroy();
      }
      if (!loc) break;
      try {
        currentUrl = new URL(loc, currentUrl).toString();
      } catch {
        break;
      }
      continue;
    }

    const contentTypeRaw = res.headers['content-type'];
    const contentType = (Array.isArray(contentTypeRaw) ? contentTypeRaw[0] : contentTypeRaw) ?? '';
    if (!/text\/html|application\/xhtml\+xml/i.test(contentType) && res.statusCode >= 200) {
      if (typeof (res.body as { destroy?: () => void }).destroy === 'function') {
        (res.body as { destroy: () => void }).destroy();
      }
      return {
        reachable: res.statusCode < 500,
        statusCode: res.statusCode,
        finalUrl: currentUrl,
        title: parsed.hostname.replace(/^www\./i, ''),
        siteName: parsed.hostname.replace(/^www\./i, ''),
        description: null,
        image: null,
        favicon: `${parsed.origin}/favicon.ico`,
        note: `Responded with HTTP ${res.statusCode} (non-HTML content).`,
      };
    }

    const html = await readPreviewHead(res.body as unknown as AsyncIterable<Uint8Array>);
    if (typeof (res.body as { destroy?: () => void }).destroy === 'function') {
      (res.body as { destroy: () => void }).destroy();
    }

    const meta = parseHtmlPreviewMetadata(html, currentUrl);
    return {
      reachable: true,
      statusCode: res.statusCode,
      finalUrl: currentUrl,
      ...meta,
      note: `Live website responded with HTTP ${res.statusCode}.`,
    };
  }

  return null;
}

export async function fetchSitePreview(domain: string): Promise<SitePreviewInfo> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PREVIEW_TIMEOUT_MS);
  timer.unref();

  try {
    const httpsRes = await tryFetchPreviewFromUrl(`https://${domain}/`, controller.signal).catch(
      () => null
    );
    if (httpsRes) return httpsRes;

    if (!controller.signal.aborted) {
      const httpRes = await tryFetchPreviewFromUrl(`http://${domain}/`, controller.signal).catch(
        () => null
      );
      if (httpRes) return httpRes;
    }
  } finally {
    clearTimeout(timer);
  }

  return {
    reachable: false,
    statusCode: null,
    finalUrl: null,
    title: null,
    siteName: null,
    description: null,
    image: null,
    favicon: null,
    note: 'No live website responded for this domain.',
  };
}

function splitApexParts(domain: string): { sld: string; tld: string } {
  const idx = domain.indexOf('.');
  if (idx === -1) return { sld: domain, tld: '' };
  return {
    sld: domain.slice(0, idx).toLowerCase(),
    tld: domain.slice(idx + 1).toLowerCase(),
  };
}

export function computeDomainNameScore(
  domain: string,
  safetyStatus: ThreatStatus = 'clean'
): DomainNameScore {
  const { sld, tld } = splitApexParts(domain);
  const len = sld.length;
  const hasHyphen = sld.includes('-');
  const hasDigit = /\d/.test(sld);
  const hyphenCount = (sld.match(/-/g) ?? []).length;
  const digitCount = (sld.match(/\d/g) ?? []).length;

  // 1. Brandable (length + no hyphens/digits)
  let brandable = 100;
  if (len <= 6) brandable = 100;
  else if (len <= 9) brandable = 92;
  else if (len <= 12) brandable = 82;
  else if (len <= 16) brandable = 68;
  else if (len <= 22) brandable = 52;
  else brandable = 38;
  if (hasHyphen) brandable -= Math.min(28, hyphenCount * 14);
  if (hasDigit) brandable -= Math.min(24, digitCount * 8);
  brandable = Math.max(10, Math.min(100, brandable));

  // 2. Pronunciation (vowel balance + consonant clusters)
  const letters = sld.replace(/[^a-z]/g, '');
  const vowels = (letters.match(/[aeiouy]/g) ?? []).length;
  const ratio = letters.length > 0 ? vowels / letters.length : 0;
  let pronunciation = 85;
  if (letters.length === 0) {
    pronunciation = 25;
  } else if (ratio >= 0.28 && ratio <= 0.55) {
    pronunciation = 96;
  } else if (ratio >= 0.2 && ratio <= 0.65) {
    pronunciation = 82;
  } else {
    pronunciation = 58;
  }
  if (/[bcdfghjklmnpqrstvwxz]{4,}/i.test(letters)) pronunciation -= 18;
  if (/(.)\1\1/.test(sld)) pronunciation -= 16;
  if (hasHyphen) pronunciation -= 10;
  pronunciation = Math.max(10, Math.min(100, pronunciation));

  // 3. Extension
  let extension = 62;
  if (tld === 'com') extension = 100;
  else if (HIGH_TRUST_TLDS.has(tld)) extension = 88;
  else if (COMMON_GOOD_TLDS.has(tld)) extension = 78;
  else if (tld.includes('.')) extension = 74;

  // 4. Cleanliness (safety + formatting hygiene)
  let cleanliness = 100;
  if (safetyStatus === 'flagged') cleanliness = 10;
  else {
    if (hasHyphen) cleanliness -= Math.min(25, hyphenCount * 15);
    if (hasDigit) cleanliness -= Math.min(20, digitCount * 8);
    if (len > 18) cleanliness -= 12;
  }
  cleanliness = Math.max(10, Math.min(100, cleanliness));

  const overall = Math.round(
    brandable * 0.35 + pronunciation * 0.25 + extension * 0.2 + cleanliness * 0.2
  );

  const label: DomainNameScore['label'] =
    safetyStatus === 'flagged'
      ? 'Weak'
      : overall >= 85
        ? 'Strong'
        : overall >= 70
          ? 'Good'
          : overall >= 50
            ? 'Fair'
            : 'Weak';

  return {
    overall: safetyStatus === 'flagged' ? Math.min(overall, 35) : overall,
    label,
    breakdown: {
      brandable,
      pronunciation,
      extension,
      cleanliness,
    },
    note: 'Structural name score based on length, readability, extension, and safety lists. Not a price appraisal.',
  };
}

export function generateAlternativeCandidates(domain: string): string[] {
  const { sld, tld } = splitApexParts(domain);
  const baseTld = tld && !tld.includes('.') ? tld : 'com';
  const cleanSld = sld.replace(/^-+|-+$/g, '') || 'site';

  const alreadyPrefixed = /^(?:get|try|use|hey)/.test(cleanSld);
  const rawStems = alreadyPrefixed
    ? [
        `${cleanSld}now`,
        `${cleanSld}hq`,
        `${cleanSld}app`,
        `${cleanSld}hub`,
        `${cleanSld}lab`,
        `${cleanSld}works`,
        `${cleanSld}pro`,
        `my${cleanSld}`,
      ]
    : [
        `get${cleanSld}`,
        `try${cleanSld}`,
        `use${cleanSld}`,
        `hey${cleanSld}`,
        `${cleanSld}hq`,
        `${cleanSld}app`,
        `${cleanSld}lab`,
        `${cleanSld}hub`,
      ];

  const out: string[] = [];
  for (const stem of rawStems) {
    if (!SINGLE_LABEL_RE.test(stem)) continue;
    const candidate = `${stem}.${baseTld}`;
    if (candidate === domain || out.includes(candidate)) continue;
    out.push(candidate);
    if (out.length >= 8) break;
  }

  return out;
}

export function normalizeResearchQuery(raw: string): { ok: boolean; domain?: string; reason?: string } {
  let cleaned = raw.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split(/[/?#]/)[0] ?? '';
  cleaned = cleaned.replace(/:\d+$/, '');
  cleaned = cleaned.replace(/^www\./, '');
  cleaned = cleaned.replace(/\.+$/, '');

  if (!cleaned) {
    return { ok: false, reason: 'Enter a domain name like example.com or a brand name.' };
  }

  if (!cleaned.includes('.')) {
    if (!SINGLE_LABEL_RE.test(cleaned)) {
      return { ok: false, reason: 'Enter a valid domain name like example.com.' };
    }
    cleaned = `${cleaned}.com`;
  }

  const sanitized = sanitizeDomain(cleaned);
  if (!sanitized.ok || !sanitized.domain) {
    return { ok: false, reason: sanitized.reason ?? 'Enter a valid domain name like example.com.' };
  }

  return { ok: true, domain: normalizeRdapTarget(sanitized.domain) };
}

async function checkResearchDns(domain: string): Promise<ResearchDnsSummary> {
  const [dohNs, dohMx, dohDs] = await Promise.all([
    queryDohAnswers(domain, 'NS', 2, 2_000),
    queryDohAnswers(domain, 'MX', 15, 2_000),
    queryDohAnswers(domain, 'DS', 43, 2_000),
  ]);

  let ns = dohNs.records
    .map((n) => n.toLowerCase().replace(/\.+$/, ''))
    .filter(Boolean);
  if (ns.length === 0 && !dohNs.ok) {
    ns = (await dns.resolveNs(domain).catch(() => [] as string[]))
      .map((n) => n.toLowerCase().replace(/\.+$/, ''))
      .filter(Boolean);
  }

  let mxPairs: Array<{ priority: number; exchange: string }> = [];
  if (dohMx.ok) {
    mxPairs = dohMx.records
      .map((line) => {
        const parts = line.split(/\s+/);
        const prio = Number.parseInt(parts[0] ?? '10', 10);
        const ex = (parts[1] ?? '').toLowerCase().replace(/\.+$/, '');
        return { priority: Number.isFinite(prio) ? prio : 10, exchange: ex };
      })
      .filter((m) => m.exchange.length > 0);
  } else {
    mxPairs = (await dns.resolveMx(domain).catch(() => [] as Array<{ exchange: string; priority: number }>))
      .map((m) => ({ priority: m.priority, exchange: m.exchange.toLowerCase().replace(/\.+$/, '') }))
      .filter((m) => m.exchange.length > 0);
  }

  const mxHosts = mxPairs
    .sort((a, b) => a.priority - b.priority)
    .map((m) => m.exchange);

  const dnssec: 'signed' | 'unsigned' | 'unknown' = !dohDs.ok
    ? 'unknown'
    : dohDs.status === 0 && dohDs.records.length > 0
      ? 'signed'
      : dohDs.status === 0 || dohDs.status === 3
        ? 'unsigned'
        : 'unknown';

  return {
    ns,
    mxHosts,
    mailProvider: detectPrimaryMailProvider(mxHosts),
    dnssec,
  };
}

function rankAvailability(state: AvailabilityState): number {
  if (state === 'available') return 0;
  if (state === 'unknown') return 1;
  return 2;
}

export function isResearchCached(domain: string): boolean {
  return researchCache.get(domain) !== undefined;
}

export async function runDomainResearch(domain: string): Promise<DomainResearchResult> {
  const cached = researchCache.get(domain);
  if (cached) {
    return { ...cached, cached: true };
  }

  const existing = inFlightResearch.get(domain);
  if (existing) {
    const shared = await existing;
    return { ...shared, cached: true };
  }

  const run = async (): Promise<DomainResearchResult> => {
    const { sld, tld } = splitApexParts(domain);
    const altCandidates = generateAlternativeCandidates(domain);
    const siblingDomains = RESEARCH_SIBLING_TLDS
      .filter((t) => t !== tld)
      .map((t) => `${sld}.${t}`);

    const [
      fast,
      rdapRes,
      historyRes,
      preview,
      dnsSummary,
      altResults,
      extResults,
      sbResult,
      dnsFilterResult,
      certHistory,
    ] = await Promise.all([
      checkFastAvailability(domain, { isPrimary: true }),
      checkRdap(domain),
      lookupDomainHistory(domain),
      fetchSitePreview(domain),
      checkResearchDns(domain),
      runWorkerPool(altCandidates, ALT_CONCURRENCY, async (candidate) => {
        const item = await checkFastAvailability(candidate);
        return {
          domain: candidate,
          tld: splitApexParts(candidate).tld,
          availability: item.availability,
          verificationSource: item.verificationSource,
          registrar: item.registrar,
        } satisfies AlternativeDomainItem;
      }),
      runWorkerPool(siblingDomains, ALT_CONCURRENCY, async (sib) => {
        const item = await checkFastAvailability(sib);
        return {
          domain: sib,
          tld: splitApexParts(sib).tld,
          availability: item.availability,
          verificationSource: item.verificationSource,
          registrar: item.registrar,
        } satisfies AlternativeDomainItem;
      }),
      safeBrowsing.check(domain),
      checkDnsThreatFilters(domain),
      checkCertHistory(domain),
    ]);

    const rdapBase = rdapIndex.getRdapBaseUrl(domain);
    const whoisServer = rdapIndex.getWhoisServer(domain);

    const registration: ResearchRegistrationInfo = {
      registrar: rdapRes.registrar ?? fast.registrar ?? null,
      createdAt: rdapRes.createdAt ?? fast.createdAt ?? null,
      expiresAt: rdapRes.expiresAt ?? fast.expiresAt ?? null,
      updatedAt: rdapRes.updatedAt ?? null,
      ageYears: rdapRes.ageYears ?? fast.ageYears ?? null,
      daysUntilExpiry: rdapRes.daysUntilExpiry ?? fast.daysUntilExpiry ?? null,
      eppStatus: rdapRes.eppStatus ?? [],
      source: rdapRes.source !== 'NONE' ? rdapRes.source : fast.verificationSource,
      rdapUrl: rdapBase ? `${rdapBase}domain/${encodeURIComponent(domain)}` : null,
      whoisServer: whoisServer || null,
    };

    const sortedAlternatives = altResults
      .slice()
      .sort((a, b) => rankAvailability(a.availability) - rankAvailability(b.availability));

    const preBuyVerdict = computePreBuyVerdict({
      safety: fast.safety,
      safeBrowsing: sbResult,
      dnsThreatFilters: dnsFilterResult,
      history: historyRes.history,
      certHistory,
    });

    const isThreatFlagged =
      fast.safety.status === 'flagged' ||
      sbResult.status === 'flagged' ||
      dnsFilterResult.status === 'blocked';
    const rawNameScore = computeDomainNameScore(
      domain,
      isThreatFlagged ? 'flagged' : fast.safety.status
    );
    const nameScore: DomainNameScore =
      sbResult.status === 'flagged' || dnsFilterResult.status === 'blocked'
        ? {
            ...rawNameScore,
            overall: Math.min(rawNameScore.overall, 25),
            label: 'Weak',
            note: 'Capped at 25 because Google Safe Browsing or a public DNS threat filter flagged this domain.',
          }
        : rawNameScore;

    const result: DomainResearchResult = {
      domain,
      sld,
      tld,
      checkedAt: new Date().toISOString(),
      cached: false,
      availability: fast.availability,
      verificationSource: fast.verificationSource,
      availabilityReason: fast.availabilityReason,
      registration,
      history: historyRes.history,
      safety: fast.safety,
      safeBrowsing: sbResult,
      dnsThreatFilters: dnsFilterResult,
      certHistory,
      preBuyVerdict,
      dns: dnsSummary,
      preview,
      nameScore,
      alternatives: sortedAlternatives,
      extensions: extResults,
      googleSearchUrl: `https://www.google.com/search?q=site:${encodeURIComponent(domain)}`,
    };

    researchCache.set(domain, result);
    return result;
  };

  const promise = run().finally(() => {
    inFlightResearch.delete(domain);
  });
  inFlightResearch.set(domain, promise);
  return await promise;
}
