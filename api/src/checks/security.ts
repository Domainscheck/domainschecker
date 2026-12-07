import net from 'node:net';
import { request } from 'undici';
import { withTimeout } from '../dsa/workerPool.js';
import { threatIntel } from '../data/threatIntel.js';
import { createPublicResolver, resolvePublicIp } from '../utils/dnsResolver.js';
import { isPrivateOrReservedIp } from '../utils/networkGuard.js';
import type {
  CheckStatus,
  DnsblHit,
  DnsblResult,
  HttpSecurityHeadersResult,
  SecurityCheckResult,
} from '../types/diagnostics.js';

const MODULE_TIMEOUT_MS = 4_000;
const MAX_DNSBL_IPS = 3;

export interface DnsblProvider {
  zone: string;
  label: string;
  severity: 'FAIL' | 'WARN';
}

/**
 * Public DNSBLs empirically verified to respond cleanly over public resolvers
 * (1.1.1.1 / 8.8.8.8) without returning resolver-block error codes like Spamhaus
 * 127.255.255.254. Queried strictly against resolved MX mail-server IPv4s (never
 * shared web CDN A-records) to avoid false positives.
 */
export const VERIFIED_DNSBLS: readonly DnsblProvider[] = [
  { zone: 'bl.spamcop.net', label: 'SpamCop', severity: 'FAIL' },
  { zone: 'b.barracudacentral.org', label: 'Barracuda', severity: 'FAIL' },
  { zone: 'psbl.surriel.com', label: 'PSBL', severity: 'FAIL' },
  { zone: 'dnsbl-1.uceprotect.net', label: 'UCEPROTECT-1', severity: 'WARN' },
];

export type Resolve4Fn = (hostname: string) => Promise<string[]>;

export function reverseIpv4(ip: string): string | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  return `${parts[3]}.${parts[2]}.${parts[1]}.${parts[0]}`;
}

/**
 * Valid DNSBL listing return codes live in 127.0.0.2 - 127.0.0.99 per RFC 5782.
 * Rejects error/policy codes in 127.255.255.x (e.g., Spamhaus 127.255.255.254
 * "query via public resolver") so resolver errors never trigger false listings.
 */
export function isValidDnsblListingCode(code: string): boolean {
  const match = /^127\.0\.0\.(\d{1,3})$/.exec(code.trim());
  if (!match?.[1]) return false;
  const octet = Number.parseInt(match[1], 10);
  return octet >= 2 && octet <= 99;
}

export async function checkDnsblForIps(
  ips: readonly string[],
  resolve4: Resolve4Fn,
  lists: readonly DnsblProvider[] = VERIFIED_DNSBLS
): Promise<DnsblResult> {
  const uniquePublicIps = [...new Set(ips)]
    .filter((ip) => net.isIPv4(ip) && !isPrivateOrReservedIp(ip))
    .slice(0, MAX_DNSBL_IPS);

  const listsChecked = lists.map((l) => l.zone);

  if (uniquePublicIps.length === 0) {
    return {
      status: 'INFO',
      checkedIps: [],
      listsChecked,
      hits: [],
      note: 'No public mail server IPv4s (MX) found to check against email blacklists',
    };
  }

  const hits: DnsblHit[] = [];

  await Promise.all(
    uniquePublicIps.flatMap((ip) => {
      const reversed = reverseIpv4(ip);
      if (!reversed) return [];
      return lists.map(async (provider) => {
        try {
          const answers = await resolve4(`${reversed}.${provider.zone}`);
          const validCodes = answers.filter(isValidDnsblListingCode);
          if (validCodes.length > 0) {
            hits.push({
              ip,
              list: provider.zone,
              code: validCodes[0]!,
              severity: provider.severity,
            });
          }
        } catch {
          // ENOTFOUND / ENODATA means not listed; timeouts ignored for individual list
        }
      });
    })
  );

  if (hits.length > 0) {
    const hasFail = hits.some((h) => h.severity === 'FAIL');
    const distinctLists = new Set(hits.map((h) => h.list)).size;
    return {
      status: hasFail || distinctLists >= 2 ? 'FAIL' : 'WARN',
      checkedIps: uniquePublicIps,
      listsChecked,
      hits,
      note: `Mail IP listed on ${hits.map((h) => `${h.list} (${h.ip})`).join(', ')}`,
    };
  }

  return {
    status: 'PASS',
    checkedIps: uniquePublicIps,
    listsChecked,
    hits: [],
    note: `Clean across ${lists.length} public email blacklists (${uniquePublicIps.length} mail IP checked)`,
  };
}

function readSingleHeader(
  headers: Record<string, string | string[] | undefined>,
  key: string
): string | null {
  const raw = headers[key];
  if (Array.isArray(raw)) return raw[0]?.trim() || null;
  if (typeof raw === 'string') return raw.trim() || null;
  return null;
}

export function parseSecurityHeadersFromResponse(
  headers: Record<string, string | string[] | undefined>
): {
  hsts: SecurityCheckResult['hsts'];
  httpHeaders: HttpSecurityHeadersResult;
} {
  const hstsRaw = readSingleHeader(headers, 'strict-transport-security');
  let hsts: SecurityCheckResult['hsts'];
  if (!hstsRaw) {
    hsts = {
      status: 'WARN',
      present: false,
      header: null,
      maxAge: null,
      includeSubDomains: false,
      preload: false,
    };
  } else {
    const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(hstsRaw);
    const maxAge = maxAgeMatch?.[1] ? Number.parseInt(maxAgeMatch[1], 10) : null;
    const includeSubDomains = /includesubdomains/i.test(hstsRaw);
    const preload = /preload/i.test(hstsRaw);
    hsts = {
      status: maxAge !== null && maxAge >= 15_552_000 ? 'PASS' : 'WARN',
      present: true,
      header: hstsRaw,
      maxAge,
      includeSubDomains,
      preload,
    };
  }

  const cspVal = readSingleHeader(headers, 'content-security-policy');
  const xfoVal = readSingleHeader(headers, 'x-frame-options');
  const xctoVal = readSingleHeader(headers, 'x-content-type-options');

  const missing: string[] = [];
  if (!cspVal) missing.push('Content-Security-Policy');
  if (!xfoVal) missing.push('X-Frame-Options');
  if (!xctoVal || xctoVal.toLowerCase() !== 'nosniff') missing.push('X-Content-Type-Options');

  const httpHeaders: HttpSecurityHeadersResult = {
    status: missing.length === 0 ? 'PASS' : 'WARN',
    csp: { present: Boolean(cspVal), value: cspVal ? cspVal.slice(0, 240) : null },
    xFrameOptions: { present: Boolean(xfoVal), value: xfoVal },
    xContentTypeOptions: {
      present: Boolean(xctoVal && xctoVal.toLowerCase() === 'nosniff'),
      value: xctoVal,
    },
    missing,
  };

  return { hsts, httpHeaders };
}

interface DohJsonResponse {
  Status?: number;
  AD?: boolean;
  Answer?: Array<{ name?: string; type?: number; data?: string }>;
}

async function queryDsRecordsViaDoh(
  domain: string,
  signal: AbortSignal
): Promise<{ status: CheckStatus; hasDsRecord: boolean; records: string[] }> {
  try {
    const res = await request(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=DS`,
      {
        method: 'GET',
        signal,
        headers: {
          accept: 'application/dns-json',
          'user-agent': 'domainschecker.net/1.0',
        },
      }
    );

    if (res.statusCode !== 200) {
      await res.body.dump();
      return { status: 'UNAVAILABLE', hasDsRecord: false, records: [] };
    }

    const json = (await res.body.json()) as DohJsonResponse;
    const dsRecords = (json.Answer ?? [])
      .filter((a) => a.type === 43 && typeof a.data === 'string')
      .map((a) => a.data!.trim())
      .slice(0, 6);

    const hasDs = dsRecords.length > 0;
    return {
      status: hasDs ? 'PASS' : 'WARN',
      hasDsRecord: hasDs,
      records: dsRecords,
    };
  } catch {
    return { status: 'UNAVAILABLE', hasDsRecord: false, records: [] };
  }
}

async function fetchHttpsSecurityHeaders(
  domain: string,
  signal: AbortSignal
): Promise<{
  hsts: SecurityCheckResult['hsts'];
  httpHeaders: HttpSecurityHeadersResult;
}> {
  const unavailable = {
    hsts: {
      status: 'UNAVAILABLE' as CheckStatus,
      present: false,
      header: null,
      maxAge: null,
      includeSubDomains: false,
      preload: false,
    },
    httpHeaders: {
      status: 'UNAVAILABLE' as CheckStatus,
      csp: { present: false, value: null },
      xFrameOptions: { present: false, value: null },
      xContentTypeOptions: { present: false, value: null },
      missing: [],
    },
  };

  try {
    const ip = await resolvePublicIp(domain, signal);
    if (isPrivateOrReservedIp(ip)) return unavailable;

    const fetchOnce = async (targetUrl: string) => {
      let res = await request(targetUrl, {
        method: 'HEAD',
        signal,
        headers: {
          'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
        },
      });
      await res.body.dump();

      if (res.statusCode === 405 || res.statusCode === 501) {
        res = await request(targetUrl, {
          method: 'GET',
          signal,
          headers: {
            'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
          },
        });
        await res.body.dump();
      }

      return res;
    };

    let res = await fetchOnce(`https://${domain}/`);
    const location = readSingleHeader(res.headers, 'location');

    // Follow 1 same-site HTTPS redirect (e.g., https://domain/ -> https://www.domain/)
    if (res.statusCode >= 300 && res.statusCode < 400 && location) {
      try {
        const nextUrl = new URL(location, `https://${domain}/`);
        const nextHost = nextUrl.hostname.toLowerCase();
        if (
          nextUrl.protocol === 'https:' &&
          (nextHost === domain || nextHost.endsWith(`.${domain}`))
        ) {
          const nextIp = await resolvePublicIp(nextHost, signal);
          if (!isPrivateOrReservedIp(nextIp)) {
            res = await fetchOnce(nextUrl.toString());
          }
        }
      } catch {
        // ignore invalid redirect target
      }
    }

    return parseSecurityHeadersFromResponse(res.headers);
  } catch {
    return unavailable;
  }
}

async function resolveMxIpv4s(
  domain: string,
  resolver: ReturnType<typeof createPublicResolver>
): Promise<string[]> {
  try {
    const mxRows = await resolver.resolveMx(domain);
    const hosts = [...mxRows]
      .sort((a, b) => a.priority - b.priority)
      .map((m) => m.exchange.toLowerCase().replace(/\.+$/, ''))
      .filter((h) => Boolean(h) && net.isIP(h) === 0)
      .slice(0, MAX_DNSBL_IPS);

    if (hosts.length === 0) return [];

    const ipLists = await Promise.all(
      hosts.map(async (host) => {
        try {
          return await resolver.resolve4(host);
        } catch {
          return [] as string[];
        }
      })
    );

    return ipLists.flat().slice(0, MAX_DNSBL_IPS);
  } catch {
    return [];
  }
}

export async function checkSecurity(domain: string): Promise<SecurityCheckResult> {
  const started = performance.now();

  const threat = threatIntel.check(domain);
  const threatIntelResult: SecurityCheckResult['threatIntel'] = !threat.loaded
    ? {
        status: 'UNAVAILABLE',
        listed: false,
        sources: [],
        note: 'Threat feeds not loaded on server',
      }
    : threat.listed
      ? {
          status: 'FAIL',
          listed: true,
          sources: threat.sources,
          note: `Domain matched active threat feed(s): ${threat.sources.join(', ')}`,
        }
      : {
          status: 'PASS',
          listed: false,
          sources: [],
          note: 'Not listed on URLhaus or OpenPhish feeds',
        };

  try {
    return await withTimeout(
      async (signal) => {
        const resolver = createPublicResolver(2_500);
        const onAbort = () => {
          try {
            resolver.cancel();
          } catch {
            // ignore
          }
        };
        signal.addEventListener('abort', onAbort, { once: true });

        try {
          const [dnssec, caaRes, mtaStsRes, headerAudit, dnsbl] = await Promise.all([
            queryDsRecordsViaDoh(domain, signal),
            resolver.resolveCaa(domain).then(
              (rows) => ({ ok: true as const, rows }),
              () => ({ ok: false as const, rows: [] as never[] })
            ),
            resolver.resolveTxt(`_mta-sts.${domain}`).then(
              (rows) => ({ ok: true as const, rows: rows.map((r) => r.join('')) }),
              () => ({ ok: false as const, rows: [] as string[] })
            ),
            fetchHttpsSecurityHeaders(domain, signal),
            resolveMxIpv4s(domain, resolver).then((mxIps) =>
              checkDnsblForIps(mxIps, (host) => resolver.resolve4(host))
            ),
          ]);

          const { hsts, httpHeaders } = headerAudit;

          const caaRecords: string[] = caaRes.ok
            ? caaRes.rows.slice(0, 10).map((r) => {
                const tag = r.issue
                  ? `issue "${r.issue}"`
                  : r.issuewild
                    ? `issuewild "${r.issuewild}"`
                    : r.iodef
                      ? `iodef "${r.iodef}"`
                      : 'unknown';
                return `${r.critical} ${tag}`;
              })
            : [];

          const caa: SecurityCheckResult['caa'] = {
            status: caaRecords.length > 0 ? 'PASS' : 'WARN',
            records: caaRecords,
          };

          const mtaStsRec =
            mtaStsRes.rows.find((r) => /^v=STSv1/i.test(r.trim()))?.trim() ?? null;
          const mtaSts: SecurityCheckResult['mtaSts'] = {
            status: mtaStsRec ? 'PASS' : 'INFO',
            present: mtaStsRec !== null,
            record: mtaStsRec,
          };

          const notes: string[] = [];
          if (threatIntelResult.listed) {
            notes.push(`ALERT: Listed on ${threatIntelResult.sources.join(', ')}`);
          }
          if (dnsbl.hits.length > 0) {
            notes.push(`BLACKLISTED MAIL IP: ${dnsbl.note}`);
          }
          if (!dnssec.hasDsRecord && dnssec.status !== 'UNAVAILABLE') {
            notes.push('DNSSEC DS record not published at parent zone');
          }
          if (caaRecords.length === 0) {
            notes.push('No CAA records restrict certificate authorities');
          }
          if (!hsts.present && hsts.status !== 'UNAVAILABLE') {
            notes.push('Strict-Transport-Security (HSTS) header missing on HTTPS root');
          }
          if (httpHeaders.missing.length > 0) {
            notes.push(`Missing HTTP security header(s): ${httpHeaders.missing.join(', ')}`);
          }

          let status: CheckStatus = 'PASS';
          if (threatIntelResult.listed || dnsbl.status === 'FAIL') {
            status = 'FAIL';
          } else if (
            dnssec.status === 'UNAVAILABLE' &&
            hsts.status === 'UNAVAILABLE' &&
            !threat.loaded
          ) {
            status = 'UNAVAILABLE';
          } else if (
            dnsbl.status === 'WARN' ||
            !dnssec.hasDsRecord ||
            caaRecords.length === 0 ||
            !hsts.present ||
            httpHeaders.missing.length > 0
          ) {
            status = 'WARN';
          }

          return {
            status,
            durationMs: Math.round(performance.now() - started),
            dnssec,
            caa,
            hsts,
            httpHeaders,
            mtaSts,
            dnsbl,
            threatIntel: threatIntelResult,
            notes,
          };
        } finally {
          signal.removeEventListener('abort', onAbort);
        }
      },
      MODULE_TIMEOUT_MS,
      `Security check (${domain})`
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Security check timed out';
    return {
      status: threatIntelResult.listed ? 'FAIL' : 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      dnssec: { status: 'UNAVAILABLE', hasDsRecord: false, records: [] },
      caa: { status: 'UNAVAILABLE', records: [] },
      hsts: {
        status: 'UNAVAILABLE',
        present: false,
        header: null,
        maxAge: null,
        includeSubDomains: false,
        preload: false,
      },
      httpHeaders: {
        status: 'UNAVAILABLE',
        csp: { present: false, value: null },
        xFrameOptions: { present: false, value: null },
        xContentTypeOptions: { present: false, value: null },
        missing: [],
      },
      mtaSts: { status: 'UNAVAILABLE', present: false, record: null },
      dnsbl: {
        status: 'UNAVAILABLE',
        checkedIps: [],
        listsChecked: VERIFIED_DNSBLS.map((l) => l.zone),
        hits: [],
        note: message,
      },
      threatIntel: threatIntelResult,
      notes: [message],
      error: message,
    };
  }
}
