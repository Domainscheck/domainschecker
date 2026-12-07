import { checkDns } from './checks/dns.js';
import { checkEmailAuth } from './checks/emailAuth.js';
import { checkSsl } from './checks/ssl.js';
import { checkSecurity } from './checks/security.js';
import { checkRdap } from './checks/rdap.js';
import { checkRedirect } from './checks/redirect.js';
import { LruCache } from './dsa/lruCache.js';
import type { CheckStatus, DomainDiagnosticResult } from './types/diagnostics.js';

const CACHE_MAX_DOMAINS = 2_000;
const CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes

export const domainCache = new LruCache<string, DomainDiagnosticResult>({
  maxCapacity: CACHE_MAX_DOMAINS,
  ttlMs: CACHE_TTL_MS,
  sweepIntervalMs: 5 * 60 * 1000,
});

/**
 * Deterministic overall status + health score invariant:
 * - PASS        => 0 FAIL, 0 WARN, 0 UNAVAILABLE, score === 100
 * - WARN        => 0 FAIL, at least 1 WARN or UNAVAILABLE, score in [1, 95] (never 100)
 * - FAIL        => at least 1 FAIL, score capped <= 69
 * - UNAVAILABLE => all modules UNAVAILABLE, score === 0
 */
export function computeOverallAndScore(statuses: readonly CheckStatus[]): {
  overallStatus: CheckStatus;
  score: number;
} {
  let failCount = 0;
  let warnCount = 0;
  let passCount = 0;
  let unavailableCount = 0;

  for (const s of statuses) {
    if (s === 'FAIL') failCount++;
    else if (s === 'WARN') warnCount++;
    else if (s === 'PASS') passCount++;
    else if (s === 'UNAVAILABLE') unavailableCount++;
  }

  const total = passCount + warnCount + failCount + unavailableCount;
  if (total === 0 || unavailableCount === total) {
    return { overallStatus: 'UNAVAILABLE', score: 0 };
  }

  // Weight each module cleanly: PASS=100, UNAVAILABLE=70, WARN=60, FAIL=0
  const rawScore = Math.round(
    (passCount * 100 + unavailableCount * 70 + warnCount * 60) / total
  );

  if (failCount > 0) {
    return {
      overallStatus: 'FAIL',
      score: Math.min(69, rawScore),
    };
  }

  if (warnCount > 0 || unavailableCount > 0) {
    return {
      overallStatus: 'WARN',
      score: Math.min(95, rawScore),
    };
  }

  return {
    overallStatus: 'PASS',
    score: 100,
  };
}

export async function runDomainDiagnostics(
  domain: string,
  options?: { bypassCache?: boolean }
): Promise<DomainDiagnosticResult> {
  if (!options?.bypassCache) {
    const cached = domainCache.get(domain);
    if (cached) {
      return {
        ...cached,
        cached: true,
      };
    }
  }

  const started = performance.now();

  const [dns, emailAuth, ssl, security, rdap, redirect] = await Promise.all([
    checkDns(domain),
    checkEmailAuth(domain),
    checkSsl(domain),
    checkSecurity(domain),
    checkRdap(domain),
    checkRedirect(domain),
  ]);

  const { overallStatus, score } = computeOverallAndScore([
    dns.status,
    emailAuth.status,
    ssl.status,
    security.status,
    rdap.status,
    redirect.status,
  ]);

  const result: DomainDiagnosticResult = {
    domain,
    checkedAt: new Date().toISOString(),
    cached: false,
    durationMs: Math.round(performance.now() - started),
    overallStatus,
    score,
    dns,
    emailAuth,
    ssl,
    security,
    rdap,
    redirect,
  };

  domainCache.set(domain, result);
  return result;
}
