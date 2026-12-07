import { Resolver } from 'node:dns/promises';

const DEFAULT_PUBLIC_DNS_SERVERS = ['1.1.1.1', '8.8.8.8', '1.0.0.1'];

function getConfiguredDnsServers(): string[] {
  const raw = process.env['DNS_SERVERS'];
  if (!raw || !raw.trim()) {
    return DEFAULT_PUBLIC_DNS_SERVERS;
  }
  const parsed = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return parsed.length > 0 ? parsed : DEFAULT_PUBLIC_DNS_SERVERS;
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
    try {
      const v4 = await resolver.resolve4(domain);
      if (v4[0]) return v4[0];
    } catch (v4Err) {
      try {
        const v6 = await resolver.resolve6(domain);
        if (v6[0]) return v6[0];
      } catch {
        throw v4Err;
      }
    }
    const err = new Error(`No A/AAAA address found for ${domain}`) as NodeJS.ErrnoException;
    err.code = 'ENOTFOUND';
    throw err;
  } finally {
    signal?.removeEventListener('abort', onAbort);
  }
}
