import { request } from 'undici';
import { withTimeout } from '../dsa/workerPool.js';
import { threatIntel } from '../data/threatIntel.js';
import { createPublicResolver, resolvePublicIp } from '../utils/dnsResolver.js';
import { isPrivateOrReservedIp } from '../utils/networkGuard.js';
import type { CheckStatus, SecurityCheckResult } from '../types/diagnostics.js';

const MODULE_TIMEOUT_MS = 4_000;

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
    // Type 43 = DS record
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

async function fetchHstsHeader(
  domain: string,
  signal: AbortSignal
): Promise<SecurityCheckResult['hsts']> {
  try {
    const ip = await resolvePublicIp(domain, signal);
    if (isPrivateOrReservedIp(ip)) {
      return {
        status: 'UNAVAILABLE',
        present: false,
        header: null,
        maxAge: null,
        includeSubDomains: false,
        preload: false,
      };
    }

    const fetchHeaderForUrl = async (targetUrl: string): Promise<{ header: string | null; location: string | null; statusCode: number }> => {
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

      const rawHeader = res.headers['strict-transport-security'];
      const header = Array.isArray(rawHeader)
        ? rawHeader[0] ?? null
        : typeof rawHeader === 'string'
          ? rawHeader
          : null;

      const rawLoc = res.headers.location;
      const location = Array.isArray(rawLoc)
        ? rawLoc[0] ?? null
        : typeof rawLoc === 'string'
          ? rawLoc
          : null;

      return { header, location, statusCode: res.statusCode };
    };

    let { header, location, statusCode } = await fetchHeaderForUrl(`https://${domain}/`);

    // If apex HTTPS redirects to same-site HTTPS (e.g. https://www.domain/), inspect canonical HTTPS hop too
    if (!header && statusCode >= 300 && statusCode < 400 && location) {
      try {
        const nextUrl = new URL(location, `https://${domain}/`);
        const nextHost = nextUrl.hostname.toLowerCase();
        if (
          nextUrl.protocol === 'https:' &&
          (nextHost === domain || nextHost.endsWith(`.${domain}`))
        ) {
          const nextIp = await resolvePublicIp(nextHost, signal);
          if (!isPrivateOrReservedIp(nextIp)) {
            const hop2 = await fetchHeaderForUrl(nextUrl.toString());
            header = hop2.header;
          }
        }
      } catch {
        // ignore invalid redirect target
      }
    }

    if (!header) {
      return {
        status: 'WARN',
        present: false,
        header: null,
        maxAge: null,
        includeSubDomains: false,
        preload: false,
      };
    }

    const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(header);
    const maxAge = maxAgeMatch?.[1] ? Number.parseInt(maxAgeMatch[1], 10) : null;
    const includeSubDomains = /includesubdomains/i.test(header);
    const preload = /preload/i.test(header);

    const status: CheckStatus = maxAge !== null && maxAge >= 15_552_000 ? 'PASS' : 'WARN';
    return {
      status,
      present: true,
      header,
      maxAge,
      includeSubDomains,
      preload,
    };
  } catch {
    return {
      status: 'UNAVAILABLE',
      present: false,
      header: null,
      maxAge: null,
      includeSubDomains: false,
      preload: false,
    };
  }
}

export async function checkSecurity(domain: string): Promise<SecurityCheckResult> {
  const started = performance.now();

  // O(1) in-memory threat intelligence lookup (URLhaus + OpenPhish)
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
          const [dnssec, caaRes, mtaStsRes, hsts] = await Promise.all([
            queryDsRecordsViaDoh(domain, signal),
            resolver.resolveCaa(domain).then(
              (rows) => ({ ok: true as const, rows }),
              () => ({ ok: false as const, rows: [] as never[] })
            ),
            resolver.resolveTxt(`_mta-sts.${domain}`).then(
              (rows) => ({ ok: true as const, rows: rows.map((r) => r.join('')) }),
              () => ({ ok: false as const, rows: [] as string[] })
            ),
            fetchHstsHeader(domain, signal),
          ]);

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
          if (!dnssec.hasDsRecord && dnssec.status !== 'UNAVAILABLE') {
            notes.push('DNSSEC DS record not published at parent zone');
          }
          if (caaRecords.length === 0) {
            notes.push('No CAA records restrict certificate authorities');
          }
          if (!hsts.present && hsts.status !== 'UNAVAILABLE') {
            notes.push('Strict-Transport-Security (HSTS) header missing on HTTPS root');
          }

          let status: CheckStatus = 'PASS';
          if (threatIntelResult.listed) {
            status = 'FAIL';
          } else if (
            dnssec.status === 'UNAVAILABLE' &&
            hsts.status === 'UNAVAILABLE' &&
            !threat.loaded
          ) {
            status = 'UNAVAILABLE';
          } else if (!dnssec.hasDsRecord || caaRecords.length === 0 || !hsts.present) {
            status = 'WARN';
          }

          return {
            status,
            durationMs: Math.round(performance.now() - started),
            dnssec,
            caa,
            hsts,
            mtaSts,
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
      mtaSts: { status: 'UNAVAILABLE', present: false, record: null },
      threatIntel: threatIntelResult,
      notes: [message],
      error: message,
    };
  }
}
