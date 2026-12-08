import { TimeoutError, withTimeout } from '../dsa/workerPool.js';
import { resolvePublicIp } from '../utils/dnsResolver.js';
import {
  isPrivateOrReservedIp,
  pinnedRequest,
  sanitizePublicErrorMessage,
} from '../utils/networkGuard.js';
import { normalizeRdapTarget } from './rdap.js';
import type {
  CheckStatus,
  RedirectCheckResult,
  RedirectConfigResult,
  RedirectHop,
  SiteAvailabilityResult,
} from '../types/diagnostics.js';

export const REDIRECT_TIMEOUT_MS = 5_500;
export const MAX_REDIRECT_HOPS = 5;

export interface SingleHopResponse {
  statusCode: number;
  location: string | null;
  durationMs: number;
}

export type HopFetcherFn = (url: string, signal: AbortSignal) => Promise<SingleHopResponse>;

const REDIRECT_STATUS_CODES = new Set<number>([301, 302, 303, 307, 308]);

function classifyRedirectCode(statusCode: number): RedirectHop['redirectType'] {
  if (statusCode === 301 || statusCode === 308) return 'permanent';
  if (statusCode === 302 || statusCode === 307 || statusCode === 303) return 'temporary';
  if (statusCode >= 300 && statusCode < 400) return 'other';
  return 'final';
}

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
 * Strictly separates Redirect Configuration (HTTPS enforcement, loops, hops, codes)
 * from Final Website Availability (HTTP 200 vs 404/403/5xx).
 */
export async function traceRedirectChain(
  domain: string,
  fetcher: HopFetcherFn,
  signal: AbortSignal,
  maxHops = MAX_REDIRECT_HOPS
): Promise<Omit<RedirectCheckResult, 'durationMs'>> {
  const startUrl = `http://${domain}/`;
  const startApex = normalizeRdapTarget(domain);
  const visited = new Set<string>();
  const hops: RedirectHop[] = [];
  const redirectNotes: string[] = [];
  const availabilityNotes: string[] = [];

  let currentUrl = startUrl;
  let loopDetected = false;
  let maxHopsExceeded = false;
  let httpsDowngrade = false;
  let crossDomainRedirect = false;
  let sawHttps = false;
  let sawWww = false;
  let sawNonWww = false;
  let finalUrl: string | null = null;
  let finalStatusCode: number | null = null;

  for (let step = 0; step <= maxHops; step++) {
    const normalizedCurrent = normalizeUrlForCycleCheck(currentUrl);
    if (visited.has(normalizedCurrent)) {
      loopDetected = true;
      redirectNotes.push(`Redirect loop detected returning to ${normalizedCurrent}.`);
      finalUrl = currentUrl;
      break;
    }
    visited.add(normalizedCurrent);

    let parsedCurrent: URL | null = null;
    try {
      parsedCurrent = new URL(currentUrl);
      if (parsedCurrent.protocol === 'https:') sawHttps = true;
      const hostLower = parsedCurrent.hostname.toLowerCase();
      if (hostLower.startsWith('www.')) sawWww = true;
      else if (hostLower === domain.toLowerCase()) sawNonWww = true;
    } catch {
      // ignore
    }

    const response = await fetcher(currentUrl, signal);
    hops.push({
      url: currentUrl,
      statusCode: response.statusCode,
      location: response.location,
      durationMs: response.durationMs,
      redirectType: classifyRedirectCode(response.statusCode),
    });

    finalUrl = currentUrl;
    finalStatusCode = response.statusCode;

    if (REDIRECT_STATUS_CODES.has(response.statusCode) && response.location) {
      let nextUrl: string;
      let parsedNext: URL;
      try {
        parsedNext = new URL(response.location, currentUrl);
        nextUrl = parsedNext.toString();
      } catch {
        redirectNotes.push(`Malformed Location header: ${response.location}`);
        break;
      }

      // Detect HTTPS -> HTTP downgrade
      if (parsedCurrent?.protocol === 'https:' && parsedNext.protocol === 'http:') {
        httpsDowngrade = true;
        redirectNotes.push(`HTTPS downgrade detected: ${currentUrl} -> ${nextUrl}`);
      }

      // Detect cross-domain redirect (outside same organizational domain)
      const nextApex = normalizeRdapTarget(parsedNext.hostname.toLowerCase());
      if (nextApex !== startApex) {
        crossDomainRedirect = true;
        redirectNotes.push(`Cross-domain redirect from ${domain} to ${parsedNext.hostname.toLowerCase()}.`);
      }

      if (step === maxHops) {
        maxHopsExceeded = true;
        redirectNotes.push(`Redirect chain exceeded maximum of ${maxHops} redirects.`);
        break;
      }

      const normalizedNext = normalizeUrlForCycleCheck(nextUrl);
      if (visited.has(normalizedNext)) {
        loopDetected = true;
        redirectNotes.push(`Redirect loop detected: ${currentUrl} -> ${nextUrl}`);
        break;
      }

      if (response.statusCode === 302) {
        redirectNotes.push(
          `Temporary redirect (302 Found) used at ${currentUrl} (301 or 308 recommended for permanent canonical redirects).`
        );
      } else if (response.statusCode === 307) {
        redirectNotes.push(
          `Temporary method-preserving redirect (307 Temporary Redirect) used at ${currentUrl} (308 recommended if permanent).`
        );
      } else if (response.statusCode === 303) {
        redirectNotes.push(`HTTP 303 See Other redirect used at ${currentUrl}.`);
      }

      currentUrl = nextUrl;
      continue;
    }

    break;
  }

  // Exact redirect count (number of 3xx redirects followed, NOT total HTTP requests)
  const redirectCount = hops.filter((h) => REDIRECT_STATUS_CODES.has(h.statusCode) && h.location).length;
  const statusCodesUsed = hops
    .filter((h) => REDIRECT_STATUS_CODES.has(h.statusCode))
    .map((h) => h.statusCode);

  const upgradesToHttps =
    !httpsDowngrade && finalUrl !== null && finalUrl.startsWith('https://');

  if (finalUrl !== null && !upgradesToHttps && !loopDetected && !httpsDowngrade) {
    redirectNotes.push('Plain HTTP root did not redirect to HTTPS.');
  }

  let wwwConsistency: RedirectConfigResult['wwwConsistency'] = 'unchanged';
  if (finalUrl) {
    try {
      const finalHost = new URL(finalUrl).hostname.toLowerCase();
      if (sawWww && sawNonWww && redirectCount >= 2 && finalHost.startsWith('www.')) {
        wwwConsistency = 'canonical_www';
      } else if (finalHost.startsWith('www.')) {
        wwwConsistency = 'canonical_www';
      } else if (finalHost === domain.toLowerCase()) {
        wwwConsistency = 'canonical_apex';
      } else {
        wwwConsistency = 'mixed';
      }
    } catch {
      wwwConsistency = 'unchanged';
    }
  }

  // 1. Evaluate HTTPS Enforcement independently
  let httpsEnforcement: CheckStatus = 'PASS';
  if (httpsDowngrade || (loopDetected && !sawHttps)) {
    httpsEnforcement = 'FAIL';
  } else if (loopDetected || maxHopsExceeded) {
    httpsEnforcement = 'FAIL';
  } else if (!upgradesToHttps) {
    httpsEnforcement = 'WARN';
  }

  // 2. Evaluate Redirect Configuration independently from final HTTP response code!
  let redirectConfigStatus: CheckStatus = 'PASS';
  if (loopDetected || maxHopsExceeded || httpsDowngrade) {
    redirectConfigStatus = 'FAIL';
  } else if (!upgradesToHttps) {
    redirectConfigStatus = 'WARN';
  } else if (redirectCount > 2) {
    redirectConfigStatus = 'WARN';
    redirectNotes.push(
      `Excessive redirect chain (${redirectCount} redirects). Consolidate to 1 permanent (301/308) hop to reduce latency.`
    );
  }

  const redirectConfig: RedirectConfigResult = {
    status: redirectConfigStatus,
    httpsEnforcement,
    upgradesToHttps,
    httpsDowngrade,
    crossDomainRedirect,
    wwwConsistency,
    redirectCount,
    loopDetected,
    maxHopsExceeded,
    statusCodesUsed,
    notes: redirectNotes,
  };

  // 3. Evaluate Final Site Availability independently from redirect config!
  let availabilityStatus: CheckStatus = 'PASS';
  let reachable = false;
  if (loopDetected || maxHopsExceeded || finalStatusCode === null) {
    availabilityStatus = 'FAIL';
    reachable = false;
    availabilityNotes.push('Could not reach a final HTTP destination due to broken redirect chain.');
  } else if (finalStatusCode >= 500) {
    availabilityStatus = 'FAIL';
    reachable = false;
    availabilityNotes.push(`Final destination returned server error HTTP ${finalStatusCode}.`);
  } else if (finalStatusCode >= 400) {
    availabilityStatus = 'WARN';
    reachable = true;
    availabilityNotes.push(
      finalStatusCode === 403
        ? 'Final destination returned HTTP 403 Forbidden (server reachable, possibly blocking automated checks).'
        : `Final destination returned client error HTTP ${finalStatusCode}.`
    );
  } else {
    availabilityStatus = 'PASS';
    reachable = true;
    availabilityNotes.push(`Final destination responded with HTTP ${finalStatusCode}.`);
  }

  const siteAvailability: SiteAvailabilityResult = {
    status: availabilityStatus,
    reachable,
    finalUrl,
    finalStatusCode,
    notes: availabilityNotes,
  };

  // Top-level summary status combines both without losing their independent breakdown
  let status: CheckStatus = 'PASS';
  if (redirectConfigStatus === 'FAIL' || availabilityStatus === 'FAIL') {
    status = 'FAIL';
  } else if (redirectConfigStatus === 'WARN' || availabilityStatus === 'WARN') {
    status = 'WARN';
  }

  return {
    status,
    startUrl,
    finalUrl,
    finalStatusCode,
    hopCount: redirectCount,
    hops,
    upgradesToHttps,
    httpsDowngrade,
    crossDomainRedirect,
    loopDetected,
    maxHopsExceeded,
    redirectConfig,
    siteAvailability,
    notes: [...redirectNotes, ...availabilityNotes],
    limitations: [
      'Traces GET from http://{domain}/ up to 5 redirects; JavaScript/meta-refresh redirects and WAF-gated browser flows are not executed.',
    ],
  };
}

/**
 * SSRF-hardened live hop fetcher:
 * Re-resolves and validates public IP on EVERY hop, then pins the TCP/TLS connection
 * to that exact IP while preserving HTTP Host header and TLS SNI.
 */
const liveHopFetcher: HopFetcherFn = async (url, signal) => {
  const started = performance.now();
  const parsed = new URL(url);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol in redirect target: ${parsed.protocol}`);
  }

  const targetIp = await resolvePublicIp(parsed.hostname, signal);
  if (isPrivateOrReservedIp(targetIp)) {
    throw new Error('Blocked redirect to private/reserved network address');
  }

  const res = await pinnedRequest(url, targetIp, {
    method: 'GET',
    signal,
    headers: {
      'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
      accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
    },
    headersTimeout: 3_000,
    bodyTimeout: 1_500,
    connectTimeout: 2_200,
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

export async function checkRedirect(
  domain: string,
  timeoutMs = REDIRECT_TIMEOUT_MS
): Promise<RedirectCheckResult> {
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
      timeoutMs,
      `Redirect check (${domain})`
    );
  } catch (err) {
    const timedOut = err instanceof TimeoutError;
    const message = sanitizePublicErrorMessage(
      err instanceof Error ? err.message : 'Redirect check failed',
      'Redirect check could not complete'
    );
    return {
      status: 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      timedOut,
      timeoutMs,
      startUrl,
      finalUrl: null,
      finalStatusCode: null,
      hopCount: 0,
      hops: [],
      upgradesToHttps: false,
      httpsDowngrade: false,
      crossDomainRedirect: false,
      loopDetected: false,
      maxHopsExceeded: false,
      redirectConfig: {
        status: 'UNAVAILABLE',
        httpsEnforcement: 'UNAVAILABLE',
        upgradesToHttps: false,
        httpsDowngrade: false,
        crossDomainRedirect: false,
        wwwConsistency: 'unchanged',
        redirectCount: 0,
        loopDetected: false,
        maxHopsExceeded: false,
        statusCodesUsed: [],
        notes: [message],
      },
      siteAvailability: {
        status: 'UNAVAILABLE',
        reachable: false,
        finalUrl: null,
        finalStatusCode: null,
        notes: [message],
      },
      notes: [message],
      limitations: ['HTTP redirect trace timed out or connection failed before reaching destination.'],
      error: message,
    };
  }
}
