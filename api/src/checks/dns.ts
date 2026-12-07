import { withTimeout } from '../dsa/workerPool.js';
import { createPublicResolver } from '../utils/dnsResolver.js';
import { detectMailProvider, detectPrimaryMailProvider } from '../data/mxProviders.js';
import type {
  CheckStatus,
  DnsCheckResult,
  MxRecordInfo,
  PtrRecordInfo,
  SoaRecordInfo,
} from '../types/diagnostics.js';

const MODULE_TIMEOUT_MS = 4_000;
const MAX_PTR_IPS = 4;

function getErrorCode(err: unknown): string {
  if (err && typeof err === 'object' && 'code' in err && typeof err.code === 'string') {
    return err.code;
  }
  return 'UNKNOWN';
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
              ? [...mxRes.value].sort((x, y) => x.priority - y.priority)
              : [];
          const mx: MxRecordInfo[] = mxRaw.slice(0, 12).map((rec) => {
            const exchange = rec.exchange.toLowerCase().replace(/\.+$/, '');
            return {
              exchange,
              priority: rec.priority,
              provider: detectMailProvider(exchange),
            };
          });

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

          // Reverse DNS (PTR) lookup on resolved A record IPs (capped to MAX_PTR_IPS)
          const ptr: PtrRecordInfo[] = await Promise.all(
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
          );

          const mailProvider = detectPrimaryMailProvider(mx.map((m) => m.exchange));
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
            if (a.length === 0 && aaaa.length === 0) {
              status = 'WARN';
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
