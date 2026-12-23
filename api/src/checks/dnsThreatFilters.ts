import http2 from 'node:http2';
import { fetch } from 'undici';
import { LruCache } from '../dsa/lruCache.js';

export type DnsFilterProviderStatus = 'clean' | 'blocked' | 'not_applicable' | 'unavailable';

export interface DnsFilterProviderResult {
  provider: 'Cloudflare Security (1.1.1.2)' | 'Quad9 (9.9.9.9)' | 'AdGuard Security DNS';
  status: DnsFilterProviderStatus;
  note: string;
}

export interface DnsThreatFiltersResult {
  status: 'clean' | 'blocked' | 'unavailable';
  blockedBy: string[];
  providers: DnsFilterProviderResult[];
  checkedAt: string;
  cached: boolean;
  note: string;
}

interface DohJsonAnswer {
  type?: number;
  data?: string;
}

interface DohJsonResponse {
  Status?: number;
  Answer?: DohJsonAnswer[];
  Authority?: Array<{ type?: number; data?: string }>;
}

export type DnsThreatFetcher = (
  url: string,
  init?: { signal?: AbortSignal; headers?: Record<string, string> }
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

const FILTER_CACHE_MAX = 2_000;
const FILTER_CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const FILTER_TIMEOUT_MS = 4_000;
const QUAD9_DOH_ORIGIN = 'https://dns.quad9.net';
const QUAD9_DOH_PATH = '/dns-query';

let quad9Session: http2.ClientHttp2Session | null = null;

function clearQuad9Session(expected?: http2.ClientHttp2Session): void {
  if (expected && quad9Session !== expected) return;
  const current = quad9Session;
  quad9Session = null;
  if (current && !current.destroyed) {
    current.destroy();
  }
}

function getQuad9Session(): http2.ClientHttp2Session {
  if (quad9Session && !quad9Session.closed && !quad9Session.destroyed) {
    return quad9Session;
  }
  const session = http2.connect(QUAD9_DOH_ORIGIN);
  session.unref();
  session.on('error', () => clearQuad9Session(session));
  session.on('close', () => clearQuad9Session(session));
  session.on('goaway', () => clearQuad9Session(session));
  quad9Session = session;
  return session;
}

export function encodeDnsAQuery(domain: string): Buffer {
  const labels = domain
    .trim()
    .toLowerCase()
    .replace(/\.+$/, '')
    .split('.')
    .filter(Boolean);
  const parts: Buffer[] = [];
  for (const label of labels) {
    const labelBuf = Buffer.from(label, 'ascii');
    parts.push(Buffer.from([labelBuf.length]), labelBuf);
  }
  parts.push(Buffer.from([0]));
  const qname = Buffer.concat(parts);

  const header = Buffer.alloc(12);
  header.writeUInt16BE(0x0000, 0); // ID = 0 per RFC 8484 caching guidance
  header.writeUInt16BE(0x0100, 2); // RD = 1
  header.writeUInt16BE(1, 4); // QDCOUNT = 1

  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(1, 0); // QTYPE = A
  tail.writeUInt16BE(1, 2); // QCLASS = IN

  return Buffer.concat([header, qname, tail]);
}

export function parseDnsWireHeader(
  buf: Buffer
): { rcode: number; ancount: number; nscount: number } | null {
  if (buf.length < 12) return null;
  return {
    rcode: buf[3]! & 0x0f,
    ancount: buf.readUInt16BE(6),
    nscount: buf.readUInt16BE(8),
  };
}

function sendQuad9RequestOnce(
  wire: Buffer,
  timeoutMs: number
): Promise<{ kind: 'ok'; data: DohJsonResponse } | { kind: 'retry' } | { kind: 'error' }> {
  return new Promise((resolve) => {
    let settled = false;
    let session: http2.ClientHttp2Session;
    let req: http2.ClientHttp2Stream | null = null;
    const chunks: Buffer[] = [];
    let status = 0;

    const finish = (
      result: { kind: 'ok'; data: DohJsonResponse } | { kind: 'retry' } | { kind: 'error' }
    ) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const timer = setTimeout(() => {
      if (req && !req.destroyed) req.close(http2.constants.NGHTTP2_CANCEL);
      finish({ kind: 'error' });
    }, timeoutMs);
    timer.unref();

    let reused = false;
    try {
      reused = Boolean(quad9Session && !quad9Session.closed && !quad9Session.destroyed);
      session = getQuad9Session();
      req = session.request({
        ':method': 'POST',
        ':path': QUAD9_DOH_PATH,
        'content-type': 'application/dns-message',
        accept: 'application/dns-message',
        'content-length': wire.length,
      });
    } catch {
      clearQuad9Session();
      finish({ kind: reused ? 'retry' : 'error' });
      return;
    }

    req.on('response', (headers) => {
      const code = headers[':status'];
      status = typeof code === 'number' ? code : 0;
    });
    req.on('data', (chunk: Buffer) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    req.on('end', () => {
      if (status !== 200) {
        finish({ kind: 'error' });
        return;
      }
      const parsed = parseDnsWireHeader(Buffer.concat(chunks));
      if (!parsed) {
        finish({ kind: 'error' });
        return;
      }
      finish({
        kind: 'ok',
        data: {
          Status: parsed.rcode,
          Answer: parsed.ancount > 0 ? [{ type: 1, data: 'resolved' }] : [],
          Authority: parsed.nscount > 0 ? [{ type: 6, data: 'authority' }] : [],
        },
      });
    });
    req.on('error', () => {
      clearQuad9Session(session);
      finish({ kind: reused ? 'retry' : 'error' });
    });

    req.end(wire);
  });
}

async function queryQuad9H2(
  domain: string,
  timeoutMs = FILTER_TIMEOUT_MS
): Promise<DohJsonResponse | null> {
  const wire = encodeDnsAQuery(domain);
  const startedAt = Date.now();
  const first = await sendQuad9RequestOnce(wire, timeoutMs);
  if (first.kind === 'ok') return first.data;
  if (first.kind === 'retry') {
    const remaining = Math.max(500, timeoutMs - (Date.now() - startedAt));
    const second = await sendQuad9RequestOnce(wire, remaining);
    return second.kind === 'ok' ? second.data : null;
  }
  return null;
}

const filterCache = new LruCache<string, DnsThreatFiltersResult>({
  maxCapacity: FILTER_CACHE_MAX,
  ttlMs: FILTER_CACHE_TTL_MS,
  sweepIntervalMs: 5 * 60 * 1000,
});

const inFlightFilters = new Map<string, Promise<DnsThreatFiltersResult>>();

async function defaultDohFetch(
  url: string,
  init?: { signal?: AbortSignal; headers?: Record<string, string> }
): Promise<{ ok: boolean; status: number; json(): Promise<unknown> }> {
  const res = await fetch(url, {
    method: 'GET',
    signal: init?.signal,
    headers: {
      accept: 'application/dns-json',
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

async function queryDoh(
  url: string,
  fetcher: DnsThreatFetcher
): Promise<DohJsonResponse | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FILTER_TIMEOUT_MS);
  timer.unref();
  try {
    const res = await fetcher(url, {
      signal: controller.signal,
      headers: { accept: 'application/dns-json' },
    });
    if (!res.ok) return null;
    const data = (await res.json()) as DohJsonResponse;
    if (!data || typeof data.Status !== 'number') return null;
    return data;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function getTypeAAnswers(resp: DohJsonResponse | null): string[] {
  if (!resp || !Array.isArray(resp.Answer)) return [];
  return resp.Answer
    .filter((a) => a.type === 1 && typeof a.data === 'string')
    .map((a) => a.data!.trim());
}

function isSinkholeIp(ip: string): boolean {
  return ip === '0.0.0.0' || ip === '::';
}

export function clearDnsThreatFilterCacheForTest(): void {
  filterCache.clear();
  inFlightFilters.clear();
}

export async function checkDnsThreatFilters(
  domain: string,
  options?: { fetcher?: DnsThreatFetcher }
): Promise<DnsThreatFiltersResult> {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, '');
  const checkedAt = new Date().toISOString();

  if (!normalized || !normalized.includes('.')) {
    return {
      status: 'unavailable',
      blockedBy: [],
      providers: [
        {
          provider: 'Cloudflare Security (1.1.1.2)',
          status: 'unavailable',
          note: 'Invalid domain name.',
        },
        {
          provider: 'Quad9 (9.9.9.9)',
          status: 'unavailable',
          note: 'Invalid domain name.',
        },
        {
          provider: 'AdGuard Security DNS',
          status: 'unavailable',
          note: 'Invalid domain name.',
        },
      ],
      checkedAt,
      cached: false,
      note: 'Invalid domain name for DNS threat filter checks.',
    };
  }

  const useCache = !options?.fetcher;
  if (useCache) {
    const cached = filterCache.get(normalized);
    if (cached) {
      return { ...cached, cached: true };
    }
    const existing = inFlightFilters.get(normalized);
    if (existing) {
      const shared = await existing;
      return { ...shared, cached: true };
    }
  }

  const run = async (): Promise<DnsThreatFiltersResult> => {
    const fetcher = options?.fetcher ?? defaultDohFetch;
    const enc = encodeURIComponent(normalized);

    const [baseline, cfSec, quad9, adguard] = await Promise.all([
      queryDoh(`https://cloudflare-dns.com/dns-query?name=${enc}&type=A`, fetcher),
      queryDoh(`https://security.cloudflare-dns.com/dns-query?name=${enc}&type=A`, fetcher),
      options?.fetcher
        ? queryDoh(`https://dns.quad9.net/dns-query?name=${enc}&type=A`, fetcher)
        : queryQuad9H2(normalized, FILTER_TIMEOUT_MS),
      queryDoh(`https://dns.adguard-dns.com/resolve?name=${enc}&type=A`, fetcher),
    ]);

    const baselineIps = getTypeAAnswers(baseline);
    const hasRealA =
      baseline !== null &&
      baseline.Status === 0 &&
      baselineIps.some((ip) => !isSinkholeIp(ip));
    const baselineIsNxdomain = baseline !== null && baseline.Status === 3;
    const baselineAllSinkhole =
      baselineIps.length > 0 && baselineIps.every((ip) => isSinkholeIp(ip));

    // Evaluate Cloudflare Security (1.1.1.2)
    let cfResult: DnsFilterProviderResult;
    if (!cfSec) {
      cfResult = {
        provider: 'Cloudflare Security (1.1.1.2)',
        status: 'unavailable',
        note: 'Cloudflare Security resolver did not respond in time.',
      };
    } else {
      const cfIps = getTypeAAnswers(cfSec);
      const cfSinkholed = cfSec.Status === 0 && cfIps.some((ip) => isSinkholeIp(ip));
      if (cfSinkholed && !baselineAllSinkhole) {
        cfResult = {
          provider: 'Cloudflare Security (1.1.1.2)',
          status: 'blocked',
          note: 'Blocked by Cloudflare Security (1.1.1.2) malware and phishing filter.',
        };
      } else {
        cfResult = {
          provider: 'Cloudflare Security (1.1.1.2)',
          status: 'clean',
          note: 'Not blocked by Cloudflare Security (1.1.1.2).',
        };
      }
    }

    // Evaluate Quad9 (9.9.9.9) — strict false-positive guard
    let q9Result: DnsFilterProviderResult;
    if (!quad9) {
      q9Result = {
        provider: 'Quad9 (9.9.9.9)',
        status: 'unavailable',
        note: 'Quad9 threat resolver did not respond in time.',
      };
    } else {
      const hasAuthority = Array.isArray(quad9.Authority) && quad9.Authority.length > 0;
      if (hasRealA && quad9.Status === 3 && !hasAuthority) {
        q9Result = {
          provider: 'Quad9 (9.9.9.9)',
          status: 'blocked',
          note: 'Blocked by Quad9 (9.9.9.9) threat intelligence filter.',
        };
      } else if (!hasRealA && baselineIsNxdomain) {
        q9Result = {
          provider: 'Quad9 (9.9.9.9)',
          status: 'not_applicable',
          note: 'Domain has no active DNS A record to test against DNS sinkholes.',
        };
      } else {
        q9Result = {
          provider: 'Quad9 (9.9.9.9)',
          status: 'clean',
          note: 'Not blocked by Quad9 (9.9.9.9).',
        };
      }
    }

    // Evaluate AdGuard Security DNS
    let agResult: DnsFilterProviderResult;
    if (!adguard) {
      agResult = {
        provider: 'AdGuard Security DNS',
        status: 'unavailable',
        note: 'AdGuard Security DNS did not respond in time.',
      };
    } else {
      const agIps = getTypeAAnswers(adguard);
      const agSinkholed = adguard.Status === 0 && agIps.some((ip) => isSinkholeIp(ip));
      if (agSinkholed && !baselineAllSinkhole) {
        agResult = {
          provider: 'AdGuard Security DNS',
          status: 'blocked',
          note: 'Blocked by AdGuard Security DNS threat filter.',
        };
      } else {
        agResult = {
          provider: 'AdGuard Security DNS',
          status: 'clean',
          note: 'Not blocked by AdGuard Security DNS.',
        };
      }
    }

    const providers = [cfResult, q9Result, agResult];
    const blockedBy = providers.filter((p) => p.status === 'blocked').map((p) => p.provider);
    const anyAvailable = providers.some((p) => p.status !== 'unavailable');

    let status: DnsThreatFiltersResult['status'];
    let note: string;
    if (blockedBy.length > 0) {
      status = 'blocked';
      note = `Blocked by ${blockedBy.join(' and ')}.`;
    } else if (!anyAvailable) {
      status = 'unavailable';
      note = 'Public DNS threat filters did not respond in time.';
    } else {
      status = 'clean';
      const activeClean = providers
        .filter((p) => p.status === 'clean')
        .map((p) => p.provider);
      const naCount = providers.filter((p) => p.status === 'not_applicable').length;
      if (activeClean.length > 0) {
        note =
          naCount > 0
            ? `Not blocked by ${activeClean.join(', ')} (domain has no active A record for Quad9 sinkhole check).`
            : `Not blocked by ${activeClean.join(' or ')}.`;
      } else {
        note = 'Domain has no active DNS A record to test against DNS sinkholes.';
      }
    }

    const result: DnsThreatFiltersResult = {
      status,
      blockedBy,
      providers,
      checkedAt,
      cached: false,
      note,
    };

    if (useCache && result.status !== 'unavailable') {
      filterCache.set(normalized, result);
    }
    return result;
  };

  if (!useCache) {
    return await run();
  }

  const promise = run().finally(() => {
    inFlightFilters.delete(normalized);
  });
  inFlightFilters.set(normalized, promise);
  return await promise;
}
