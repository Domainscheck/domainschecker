import { Resolver } from 'node:dns/promises';
import type { DnsRecordErrorClass } from '../types/diagnostics.js';
import { isPrivateOrReservedIp, SsrfBlockedError } from './networkGuard.js';

const DEFAULT_PUBLIC_DNS_SERVERS = ['1.1.1.1', '8.8.8.8', '1.0.0.1'];

export function getConfiguredDnsServers(): string[] {
  const raw = process.env['DNS_SERVERS'];
  if (!raw || !raw.trim()) {
    return [...DEFAULT_PUBLIC_DNS_SERVERS];
  }
  const parsed = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return parsed.length > 0 ? parsed : [...DEFAULT_PUBLIC_DNS_SERVERS];
}

export function getDnsErrorCode(err: unknown): string {
  if (err && typeof err === 'object' && 'code' in err && typeof err.code === 'string') {
    return err.code;
  }
  return 'UNKNOWN';
}

export function classifyDnsError(err: unknown): DnsRecordErrorClass {
  const code = getDnsErrorCode(err).toUpperCase();
  if (code === 'ENOTFOUND' || code === 'NXDOMAIN') return 'NXDOMAIN';
  if (code === 'ENODATA' || code === 'NODATA') return 'NODATA';
  if (code === 'ESERVFAIL' || code === 'SERVFAIL') return 'SERVFAIL';
  if (code === 'ETIMEOUT' || code === 'ETIMEDOUT' || code === 'ECANCELLED' || code === 'ABORT_ERR') {
    return 'TIMEOUT';
  }
  if (code === 'ECONNREFUSED' || code === 'EREFUSED' || code === 'REFUSED') return 'REFUSED';
  return 'UNKNOWN';
}

/**
 * Creates a fresh c-ares DNS Resolver explicitly bound to reliable public
 * recursive resolvers (Cloudflare 1.1.1.1 / Google 8.8.8.8) so containers and
 * Windows hosts where OS stub defaults to 127.0.0.1 never fail with ECONNREFUSED.
 */
export function createPublicResolver(timeoutMs = 2_800): Resolver {
  const resolver = new Resolver({ timeout: timeoutMs, tries: 1 });
  resolver.setServers(getConfiguredDnsServers());
  return resolver;
}

/**
 * Fast IPv4-first public resolution (falls back to IPv6) avoiding slow OS stub resolvers.
 * Checks ALL resolved addresses so a dual-homed or split-horizon record pointing to a
 * private/reserved IP is rejected rather than bypassed.
 */
export async function resolvePublicIp(domain: string, signal?: AbortSignal): Promise<string> {
  const resolver = createPublicResolver(1_800);
  const onAbort = () => {
    try {
      resolver.cancel();
    } catch {
      // ignore
    }
  };
  signal?.addEventListener('abort', onAbort, { once: true });

  try {
    let v4Err: unknown = null;
    try {
      const v4 = await resolver.resolve4(domain);
      if (v4.length > 0) {
        for (const ip of v4) {
          if (isPrivateOrReservedIp(ip)) {
            throw new SsrfBlockedError();
          }
        }
        return v4[0]!;
      }
    } catch (err) {
      if (err instanceof SsrfBlockedError) throw err;
      v4Err = err;
    }

    try {
      const v6 = await resolver.resolve6(domain);
      if (v6.length > 0) {
        for (const ip of v6) {
          if (isPrivateOrReservedIp(ip)) {
            throw new SsrfBlockedError();
          }
        }
        return v6[0]!;
      }
    } catch (err) {
      if (err instanceof SsrfBlockedError) throw err;
      if (v4Err) throw v4Err;
      throw err;
    }

    const err = new Error(`No A/AAAA address found for ${domain}`) as NodeJS.ErrnoException;
    err.code = 'ENOTFOUND';
    throw err;
  } finally {
    signal?.removeEventListener('abort', onAbort);
  }
}
