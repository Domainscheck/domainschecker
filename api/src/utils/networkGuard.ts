import { isIP } from 'node:net';
import type { LookupAddress } from 'node:dns';
import { Agent, request as undiciRequest, type Dispatcher } from 'undici';

function expandIpv6ToWords(ip: string): number[] | null {
  const zoneIdx = ip.indexOf('%');
  let clean = (zoneIdx === -1 ? ip : ip.slice(0, zoneIdx)).toLowerCase();

  // Convert trailing embedded IPv4 (e.g., ::ffff:127.0.0.1 or ::127.0.0.1) to two 16-bit hex words
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.slice(lastColon + 1).includes('.')) {
    const v4Part = clean.slice(lastColon + 1);
    if (isIP(v4Part) !== 4) return null;
    const octets = v4Part.split('.').map((n) => Number.parseInt(n, 10));
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = clean.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);

  if (halves.length === 1 && left.length !== 8) return null;
  if (missing < 0) return null;

  const groups = [
    ...left,
    ...Array<string>(halves.length === 2 ? missing : 0).fill('0'),
    ...right,
  ];
  if (groups.length !== 8) return null;

  const words: number[] = [];
  for (const g of groups) {
    const val = Number.parseInt(g, 16);
    if (Number.isNaN(val) || val < 0 || val > 0xffff) return null;
    words.push(val);
  }
  return words;
}

function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (a === 0) return true; // 0.0.0.0/8 unspecified / "this network"
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT + Alibaba metadata 100.100.100.200
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata (AWS/GCP/Azure)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24 IETF protocol, 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 deprecated 6to4 relay
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a >= 224) return true; // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255 broadcast
  if (a === 255 && b === 255 && c === 255 && d === 255) return true;
  return false;
}

/**
 * Returns true if an IPv4 or IPv6 address belongs to a private, loopback,
 * link-local, carrier-grade NAT, cloud metadata, IPv4-mapped/compatible,
 * NAT64, Teredo, private 6to4, multicast, or unspecified range.
 * Used to prevent SSRF when connecting via TLS/HTTP.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().replace(/^\[|\]$/g, '');
  const version = isIP(ip);

  if (version === 4) {
    const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b, c, d] = parts as [number, number, number, number];
    return isPrivateOrReservedIpv4Octets(a, b, c, d);
  }

  if (version === 6) {
    const words = expandIpv6ToWords(ip);
    if (!words) return true;
    const [w0, w1, w2, w3, w4, w5, w6, w7] = words as [
      number,
      number,
      number,
      number,
      number,
      number,
      number,
      number,
    ];

    // :: (unspecified) and ::1 (loopback)
    const firstSixZero = w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0;
    if (firstSixZero && w6 === 0 && (w7 === 0 || w7 === 1)) return true;

    // IPv4-compatible (::a.b.c.d) — deprecated, block all
    if (firstSixZero && (w6 !== 0 || w7 !== 0)) return true;

    // IPv4-mapped (::ffff:a.b.c.d) AND IPv4-translated (::ffff:0:a.b.c.d)
    if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0xffff) {
      return isPrivateOrReservedIpv4Octets(w6 >> 8, w6 & 0xff, w7 >> 8, w7 & 0xff);
    }
    if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0xffff && w5 === 0) {
      return isPrivateOrReservedIpv4Octets(w6 >> 8, w6 & 0xff, w7 >> 8, w7 & 0xff);
    }

    // NAT64 well-known prefix 64:ff9b::/96 & local-use 64:ff9b:1::/48
    if (w0 === 0x0064 && w1 === 0xff9b) {
      if (w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0) {
        return isPrivateOrReservedIpv4Octets(w6 >> 8, w6 & 0xff, w7 >> 8, w7 & 0xff);
      }
      if (w2 === 0x0001) return true;
    }

    // Discard-only 100::/64
    if (w0 === 0x0100 && w1 === 0 && w2 === 0 && w3 === 0) return true;

    // Unique Local fc00::/7 (includes fd00:ec2::254 AWS IPv6 metadata)
    if ((w0 & 0xfe00) === 0xfc00) return true;

    // Link-local fe80::/10
    if ((w0 & 0xffc0) === 0xfe80) return true;

    // Deprecated site-local fec0::/10
    if ((w0 & 0xffc0) === 0xfec0) return true;

    // Multicast ff00::/8
    if ((w0 & 0xff00) === 0xff00) return true;

    // Teredo 2001:0000::/32 and Documentation 2001:db8::/32 and Benchmarking 2001:2::/48
    if (w0 === 0x2001 && (w1 === 0x0000 || w1 === 0x0db8 || (w1 === 0x0002 && w2 === 0x0000))) {
      return true;
    }

    // 6to4 2002::/16 — inspect embedded IPv4 in w1:w2
    if (w0 === 0x2002) {
      return isPrivateOrReservedIpv4Octets(w1 >> 8, w1 & 0xff, w2 >> 8, w2 & 0xff);
    }

    return false;
  }

  return true;
}

export class SsrfBlockedError extends Error {
  public readonly code = 'PRIVATE_IP_BLOCKED';

  constructor(message = 'Destination IP is private or reserved and was blocked for safety') {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

/**
 * Performs an HTTP/HTTPS request pinned to a pre-validated public IP address.
 * Eliminates DNS rebinding (TOCTOU) between DNS validation and socket connect
 * while preserving the original hostname for HTTP Host headers and TLS SNI.
 */
export async function pinnedRequest(
  targetUrl: string,
  pinnedIp: string,
  options: {
    method: 'GET' | 'HEAD';
    signal?: AbortSignal;
    headers?: Record<string, string>;
    bodyTimeout?: number;
    headersTimeout?: number;
    connectTimeout?: number;
  }
): Promise<Dispatcher.ResponseData> {
  if (isPrivateOrReservedIp(pinnedIp)) {
    throw new SsrfBlockedError();
  }

  const family = isIP(pinnedIp);
  if (family !== 4 && family !== 6) {
    throw new SsrfBlockedError();
  }

  const parsed = new URL(targetUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol: ${parsed.protocol}`);
  }

  const expectedHost = parsed.hostname.toLowerCase();

  const agent = new Agent({
    connections: 1,
    keepAliveTimeout: 10,
    keepAliveMaxTimeout: 10,
    connect: {
      timeout: options.connectTimeout ?? 2_500,
      servername: parsed.protocol === 'https:' ? expectedHost : undefined,
      lookup: (hostname, lookupOpts, callback) => {
        // Strict pin: refuse if undici ever attempts to resolve an unexpected host
        if (hostname.toLowerCase() !== expectedHost) {
          callback(new SsrfBlockedError('Unexpected host resolution during pinned request'), '', 4);
          return;
        }
        if (isPrivateOrReservedIp(pinnedIp)) {
          callback(new SsrfBlockedError(), '', 4);
          return;
        }
        if (lookupOpts && typeof lookupOpts === 'object' && lookupOpts.all) {
          const results: LookupAddress[] = [{ address: pinnedIp, family }];
          (callback as (err: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void)(
            null,
            results
          );
          return;
        }
        callback(null, pinnedIp, family);
      },
    },
  });

  try {
    return await undiciRequest(targetUrl, {
      method: options.method,
      dispatcher: agent,
      signal: options.signal,
      headers: options.headers,
      headersTimeout: options.headersTimeout ?? 3_000,
      bodyTimeout: options.bodyTimeout ?? 2_000,
    });
  } finally {
    void agent.close().catch(() => {});
  }
}

/**
 * Strips internal IP addresses, filesystem paths, and stack traces from
 * error strings before exposing them in public API responses.
 */
export function sanitizePublicErrorMessage(raw: string, fallback = 'Diagnostic check failed'): string {
  const firstLine = raw.split(/\r?\n/)[0]?.trim() ?? '';
  if (!firstLine) return fallback;

  // Mask private/reserved IPv4 literals so internal infrastructure is never leaked
  const redacted = firstLine
    .replace(/\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g, '[redacted-private-ip]')
    .replace(/(?:\/[A-Za-z0-9._-]+){3,}|[A-Za-z]:\\[^\s]+/g, '[redacted-path]');

  return redacted.slice(0, 240) || fallback;
}
