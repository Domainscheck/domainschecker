import net from 'node:net';
import { withTimeout } from '../dsa/workerPool.js';
import { createPublicResolver } from '../utils/dnsResolver.js';
import { detectMailProvider, detectPrimaryMailProvider } from '../data/mxProviders.js';
import type {
  CheckStatus,
  DnsCheckResult,
  MxReadinessInfo,
  MxRecordInfo,
  PtrRecordInfo,
  SoaRecordInfo,
} from '../types/diagnostics.js';

const MODULE_TIMEOUT_MS = 4_000;
const MAX_PTR_IPS = 4;
const MAX_MX_RESOLVE = 4;

function getErrorCode(err: unknown): string {
  if (err && typeof err === 'object' && 'code' in err && typeof err.code === 'string') {
    return err.code;
  }
  return 'UNKNOWN';
}

export function evaluateMxReadiness(mx: readonly MxRecordInfo[]): MxReadinessInfo {
  if (mx.length === 0) {
    return {
      status: 'WARN',
      resolvableCount: 0,
      unresolvableHosts: [],
      isNullMx: false,
      notes: ['No MX records published (domain cannot reliably receive email)'],
    };
  }

  // RFC 7505 Null MX: single record "0 ." normalized to empty string
  if (mx.length === 1 && mx[0]!.priority === 0 && mx[0]!.exchange === '') {
    return {
      status: 'INFO',
      resolvableCount: 0,
      unresolvableHosts: [],
      isNullMx: true,
      notes: ['Null MX (0 .) published: domain explicitly declines incoming email'],
    };
  }

  const checked = mx.slice(0, MAX_MX_RESOLVE);
  const resolvableCount = checked.filter((m) => m.resolvable).length;
  const unresolvableHosts = checked.filter((m) => !m.resolvable).map((m) => m.exchange || '(empty)');
  const notes: string[] = [];

  if (resolvableCount === 0) {
    notes.push(
      `None of the MX mail hosts resolved to an IP address: ${unresolvableHosts.join(', ')}`
    );
    return {
      status: 'FAIL',
      resolvableCount,
      unresolvableHosts,
      isNullMx: false,
      notes,
    };
  }

  if (unresolvableHosts.length > 0) {
    notes.push(`Unresolvable MX mail host(s): ${unresolvableHosts.join(', ')}`);
    return {
      status: 'WARN',
      resolvableCount,
      unresolvableHosts,
      isNullMx: false,
      notes,
    };
  }

  return {
    status: 'PASS',
    resolvableCount,
    unresolvableHosts: [],
    isNullMx: false,
    notes: [],
  };
}

export async function checkDns(domain: string): Promise<DnsCheckResult> {
  const started = performance.now();

  try {
    return await withTimeout(
      async (signal) => {
        const resolver = createPublicResolver(3_000);
        const onAbort = () => {
          try {
            resolver.cancel();
          } catch {
            // ignore cancel error
          }
        };
        signal.addEventListener('abort', onAbort, { once: true });

        try {
          const [aRes, aaaaRes, mxRes, nsRes, txtRes, soaRes] = await Promise.allSettled([
            resolver.resolve4(domain),
            resolver.resolve6(domain),
            resolver.resolveMx(domain),
            resolver.resolveNs(domain),
            resolver.resolveTxt(domain),
            resolver.resolveSoa(domain),
          ]);

          const a = aRes.status === 'fulfilled' ? aRes.value.slice(0, 16) : [];
          const aaaa = aaaaRes.status === 'fulfilled' ? aaaaRes.value.slice(0, 16) : [];

          const mxRaw =
            mxRes.status === 'fulfilled'
              ? [...mxRes.value].sort((x, y) => x.priority - y.priority).slice(0, 12)
              : [];

          // Resolve MX mail hostnames AND PTR reverse lookups concurrently
          const [mx, ptr] = await Promise.all([
            Promise.all(
              mxRaw.map(async (rec, idx): Promise<MxRecordInfo> => {
                const exchange = rec.exchange.toLowerCase().replace(/\.+$/, '');
                const provider = exchange ? detectMailProvider(exchange) : null;

                // RFC 7505 Null MX or RFC 2181 bare IP violation
                if (!exchange || net.isIP(exchange) !== 0 || idx >= MAX_MX_RESOLVE) {
                  return {
                    exchange,
                    priority: rec.priority,
                    provider,
                    resolvedIps: [],
                    resolvable: idx >= MAX_MX_RESOLVE ? true : false,
                  };
                }

                const [v4, v6] = await Promise.allSettled([
                  resolver.resolve4(exchange),
                  resolver.resolve6(exchange),
                ]);
                const ipv4 = v4.status === 'fulfilled' ? v4.value : [];
                const ipv6 = v6.status === 'fulfilled' ? v6.value : [];
                const resolvedIps = [...ipv4, ...ipv6].slice(0, 4);

                return {
                  exchange,
                  priority: rec.priority,
                  provider,
                  resolvedIps,
                  resolvable: resolvedIps.length > 0,
                };
              })
            ),
            Promise.all(
              a.slice(0, MAX_PTR_IPS).map(async (ip): Promise<PtrRecordInfo> => {
                try {
                  const hosts = await resolver.reverse(ip);
                  return {
                    ip,
                    hostnames: hosts.map((h) => h.toLowerCase().replace(/\.+$/, '')).slice(0, 5),
                    status: hosts.length > 0 ? 'PASS' : 'WARN',
                  };
                } catch (err) {
                  const code = getErrorCode(err);
                  if (code === 'ENOTFOUND' || code === 'ENODATA') {
                    return {
                      ip,
                      hostnames: [],
                      status: 'WARN',
                      error: 'No PTR record published for IP',
                    };
                  }
                  return {
                    ip,
                    hostnames: [],
                    status: 'UNAVAILABLE',
                    error: `Reverse lookup failed (${code})`,
                  };
                }
              })
            ),
          ]);

          const ns =
            nsRes.status === 'fulfilled'
              ? nsRes.value.map((n) => n.toLowerCase().replace(/\.+$/, '')).slice(0, 12)
              : [];

          const txt =
            txtRes.status === 'fulfilled'
              ? txtRes.value.map((chunks) => chunks.join('')).slice(0, 20)
              : [];

          let soa: SoaRecordInfo | null = null;
          if (soaRes.status === 'fulfilled') {
            soa = {
              nsname: soaRes.value.nsname.toLowerCase().replace(/\.+$/, ''),
              hostmaster: soaRes.value.hostmaster.toLowerCase().replace(/\.+$/, ''),
              serial: soaRes.value.serial,
              refresh: soaRes.value.refresh,
              retry: soaRes.value.retry,
              expire: soaRes.value.expire,
              minttl: soaRes.value.minttl,
            };
          }

          const mxReadiness = evaluateMxReadiness(mx);
          const mailProvider = detectPrimaryMailProvider(mx.map((m) => m.exchange).filter(Boolean));
          const notes: string[] = [];

          const hasAnyRecord =
            a.length > 0 || aaaa.length > 0 || mx.length > 0 || ns.length > 0 || soa !== null;

          let status: CheckStatus = 'PASS';
          if (!hasAnyRecord) {
            const aErr = aRes.status === 'rejected' ? getErrorCode(aRes.reason) : 'ENOTFOUND';
            if (aErr === 'ETIMEOUT' || aErr === 'ECONNREFUSED' || aErr === 'ESERVFAIL') {
              status = 'UNAVAILABLE';
              notes.push(`Authoritative DNS did not respond (${aErr})`);
            } else {
              status = 'FAIL';
              notes.push(`No DNS records found (${aErr})`);
            }
          } else {
            if (mxReadiness.status === 'FAIL') {
              status = 'FAIL';
              notes.push(...mxReadiness.notes);
            } else if (mxReadiness.status === 'WARN' && mx.length > 0) {
              status = 'WARN';
              notes.push(...mxReadiness.notes);
            }

            if (a.length === 0 && aaaa.length === 0) {
              if (status === 'PASS') status = 'WARN';
              notes.push('No A or AAAA records found for apex domain');
            }
            if (ns.length < 2) {
              if (status === 'PASS') status = 'WARN';
              notes.push(
                ns.length === 0
                  ? 'No NS records returned for domain'
                  : 'Only 1 nameserver found (RFC 2182 recommends >= 2)'
              );
            }
            if (mx.length === 0) {
              notes.push('No MX records published (domain may not receive email)');
            }
            if (a.length > 0 && ptr.every((p) => p.hostnames.length === 0)) {
              notes.push('No reverse DNS (PTR) record found for resolved A record IP(s)');
            }
          }

          return {
            status,
            durationMs: Math.round(performance.now() - started),
            a,
            aaaa,
            mx,
            mxReadiness,
            mailProvider,
            ns,
            txt,
            soa,
            ptr,
            notes,
          };
        } finally {
          signal.removeEventListener('abort', onAbort);
        }
      },
      MODULE_TIMEOUT_MS,
      `DNS check (${domain})`
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'DNS lookup timed out';
    return {
      status: 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      a: [],
      aaaa: [],
      mx: [],
      mxReadiness: {
        status: 'UNAVAILABLE',
        resolvableCount: 0,
        unresolvableHosts: [],
        isNullMx: false,
        notes: [message],
      },
      mailProvider: null,
      ns: [],
      txt: [],
      soa: null,
      ptr: [],
      notes: [message],
      error: message,
    };
  }
}
