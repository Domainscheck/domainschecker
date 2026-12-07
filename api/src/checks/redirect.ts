import { request } from 'undici';
import { withTimeout } from '../dsa/workerPool.js';
import { resolvePublicIp } from '../utils/dnsResolver.js';
import { isPrivateOrReservedIp } from '../utils/networkGuard.js';
import type { CheckStatus, RedirectCheckResult, RedirectHop } from '../types/diagnostics.js';

const MODULE_TIMEOUT_MS = 4_000;
export const MAX_REDIRECT_HOPS = 5;

export interface SingleHopResponse {
  statusCode: number;
  location: string | null;
  durationMs: number;
}

export type HopFetcherFn = (url: string, signal: AbortSignal) => Promise<SingleHopResponse>;

const REDIRECT_STATUS_CODES = new Set<number>([301, 302, 303, 307, 308]);

function normalizeUrlForCycleCheck(raw: string): string {
  try {
    const parsed = new URL(raw);
    parsed.hostname = parsed.hostname.toLowerCase();
    if (
      (parsed.protocol === 'http:' && parsed.port === '80') ||
      (parsed.protocol === 'https:' && parsed.port === '443')
    ) {
      parsed.port = '';
    }
    return parsed.toString();
  } catch {
    return raw;
  }
}

/**
 * Iterative Redirect Chain Tracer with O(H) Set-based cycle detection.
 * Starts at http://{domain}/ with redirect: "manual" and max 5 hops.
 */
export async function traceRedirectChain(
  domain: string,
  fetcher: HopFetcherFn,
  signal: AbortSignal,
  maxHops = MAX_REDIRECT_HOPS
): Promise<Omit<RedirectCheckResult, 'durationMs'>> {
  const startUrl = `http://${domain}/`;
  const visited = new Set<string>();
  const hops: RedirectHop[] = [];
  const notes: string[] = [];

  let currentUrl = startUrl;
  let loopDetected = false;
  let maxHopsExceeded = false;
  let finalUrl: string | null = null;
  let finalStatusCode: number | null = null;

  for (let step = 0; step <= maxHops; step++) {
    const normalizedCurrent = normalizeUrlForCycleCheck(currentUrl);
    if (visited.has(normalizedCurrent)) {
      loopDetected = true;
      notes.push(`Redirect loop detected returning to ${normalizedCurrent}`);
      finalUrl = currentUrl;
      break;
    }
    visited.add(normalizedCurrent);

    const response = await fetcher(currentUrl, signal);
    hops.push({
      url: currentUrl,
      statusCode: response.statusCode,
      location: response.location,
      durationMs: response.durationMs,
    });

    finalUrl = currentUrl;
    finalStatusCode = response.statusCode;

    if (REDIRECT_STATUS_CODES.has(response.statusCode) && response.location) {
      let nextUrl: string;
      try {
        nextUrl = new URL(response.location, currentUrl).toString();
      } catch {
        notes.push(`Malformed Location header: ${response.location}`);
        break;
      }

      if (step === maxHops) {
        maxHopsExceeded = true;
        notes.push(`Redirect chain exceeded maximum of ${maxHops} hops`);
        break;
      }

      const normalizedNext = normalizeUrlForCycleCheck(nextUrl);
      if (visited.has(normalizedNext)) {
        loopDetected = true;
        notes.push(`Redirect loop detected: ${currentUrl} -> ${nextUrl}`);
        break;
      }

      if (response.statusCode === 302 || response.statusCode === 307) {
        notes.push(`Temporary redirect (${response.statusCode}) used at ${currentUrl}`);
      }

      currentUrl = nextUrl;
      continue;
    }

    break;
  }

  const upgradesToHttps = finalUrl !== null && finalUrl.startsWith('https://');
  if (!upgradesToHttps && finalUrl !== null && !loopDetected) {
    notes.push('HTTP root did not upgrade to HTTPS');
  }

  let status: CheckStatus = 'PASS';
  if (loopDetected) {
    status = 'FAIL';
  } else if (maxHopsExceeded) {
    status = 'FAIL';
  } else if (finalStatusCode !== null && finalStatusCode >= 500) {
    status = 'FAIL';
    notes.push(`Final destination returned server error HTTP ${finalStatusCode}`);
  } else if (!upgradesToHttps) {
    status = 'WARN';
  } else if (finalStatusCode !== null && finalStatusCode >= 400) {
    status = 'WARN';
    notes.push(`Final destination returned HTTP ${finalStatusCode}`);
  } else if (hops.length > 3) {
    status = 'WARN';
    notes.push(`Long redirect chain (${hops.length - 1} redirects) adds latency`);
  }

  return {
    status,
    startUrl,
    finalUrl,
    finalStatusCode,
    hopCount: Math.max(0, hops.length - 1),
    hops,
    upgradesToHttps,
    loopDetected,
    maxHopsExceeded,
    notes,
  };
}

const liveHopFetcher: HopFetcherFn = async (url, signal) => {
  const started = performance.now();
  const parsed = new URL(url);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol in redirect target: ${parsed.protocol}`);
  }

  const targetIp = await resolvePublicIp(parsed.hostname, signal);
  if (isPrivateOrReservedIp(targetIp)) {
    throw new Error(`Blocked redirect to private/reserved IP (${targetIp})`);
  }

  const res = await request(url, {
    method: 'GET',
    signal,
    headers: {
      'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
      accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
    },
  });

  await res.body.dump();

  const rawLoc = res.headers.location;
  const location = Array.isArray(rawLoc)
    ? rawLoc[0] ?? null
    : typeof rawLoc === 'string'
      ? rawLoc
      : null;

  return {
    statusCode: res.statusCode,
    location,
    durationMs: Math.round(performance.now() - started),
  };
};

export async function checkRedirect(domain: string): Promise<RedirectCheckResult> {
  const started = performance.now();
  const startUrl = `http://${domain}/`;

  try {
    return await withTimeout(
      async (signal) => {
        const result = await traceRedirectChain(domain, liveHopFetcher, signal, MAX_REDIRECT_HOPS);
        return {
          ...result,
          durationMs: Math.round(performance.now() - started),
        };
      },
      MODULE_TIMEOUT_MS,
      `Redirect check (${domain})`
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Redirect check failed';
    return {
      status: 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      startUrl,
      finalUrl: null,
      finalStatusCode: null,
      hopCount: 0,
      hops: [],
      upgradesToHttps: false,
      loopDetected: false,
      maxHopsExceeded: false,
      notes: [message],
      error: message,
    };
  }
}
