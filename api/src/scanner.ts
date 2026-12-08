import { checkDns, DNS_TIMEOUT_MS } from './checks/dns.js';
import { checkEmailAuth, EMAIL_AUTH_TIMEOUT_MS } from './checks/emailAuth.js';
import { checkSsl, SSL_TIMEOUT_MS } from './checks/ssl.js';
import { checkSecurity, SECURITY_TIMEOUT_MS } from './checks/security.js';
import { checkRdap, RDAP_TIMEOUT_MS } from './checks/rdap.js';
import { checkRedirect, REDIRECT_TIMEOUT_MS } from './checks/redirect.js';
import { LruCache } from './dsa/lruCache.js';
import {
  GlobalDomainSemaphore,
  MAX_GLOBAL_CONCURRENT_DOMAINS,
} from './middleware/rateLimiter.js';
import {
  buildDiagnosticFindings,
  computeOverallAndScore,
  evaluateDomainScoring,
} from './scoring.js';
import type { DomainDiagnosticResult } from './types/diagnostics.js';

export { computeOverallAndScore, evaluateDomainScoring, buildDiagnosticFindings };

export const CACHE_MAX_DOMAINS = 5_000;
export const CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes

export const MODULE_TIMEOUT_BUDGETS = {
  dns: DNS_TIMEOUT_MS,
  emailAuth: EMAIL_AUTH_TIMEOUT_MS,
  ssl: SSL_TIMEOUT_MS,
  security: SECURITY_TIMEOUT_MS,
  rdap: RDAP_TIMEOUT_MS,
  redirect: REDIRECT_TIMEOUT_MS,
} as const;

export const domainCache = new LruCache<string, DomainDiagnosticResult>({
  maxCapacity: CACHE_MAX_DOMAINS,
  ttlMs: CACHE_TTL_MS,
  sweepIntervalMs: 5 * 60 * 1000,
});

export const globalDomainSemaphore = new GlobalDomainSemaphore(MAX_GLOBAL_CONCURRENT_DOMAINS);

/**
 * In-Flight Request Coalescing (Singleflight):
 * Ensures N concurrent callers requesting the exact same key share 1 single
 * underlying execution promise and clean up deterministically in `finally`.
 */
export class Singleflight<T> {
  private readonly inFlight = new Map<string, Promise<T>>();

  public get size(): number {
    return this.inFlight.size;
  }

  public async do(key: string, fn: () => Promise<T>): Promise<{ value: T; shared: boolean }> {
    const existing = this.inFlight.get(key);
    if (existing) {
      const value = await existing;
      return { value, shared: true };
    }

    const promise = fn().finally(() => {
      this.inFlight.delete(key);
    });
    this.inFlight.set(key, promise);

    const value = await promise;
    return { value, shared: false };
  }
}

export const domainSingleflight = new Singleflight<DomainDiagnosticResult>();

export function buildDiagnosticCacheKey(domain: string, dkimSelector?: string): string {
  const selector = dkimSelector?.trim().toLowerCase() || undefined;
  return selector ? `${domain}|dkim:${selector}` : domain;
}

export function isDomainCached(domain: string, dkimSelector?: string): boolean {
  return domainCache.hasFresh(buildDiagnosticCacheKey(domain, dkimSelector));
}

export async function runDomainDiagnostics(
  domain: string,
  options?: { bypassCache?: boolean; dkimSelector?: string }
): Promise<DomainDiagnosticResult> {
  const selector = options?.dkimSelector?.trim().toLowerCase() || undefined;
  const cacheKey = buildDiagnosticCacheKey(domain, selector);

  if (!options?.bypassCache) {
    const cached = domainCache.get(cacheKey);
    if (cached) {
      return {
        ...cached,
        cached: true,
      };
    }
  }

  const { value, shared } = await domainSingleflight.do(cacheKey, async () => {
    if (!options?.bypassCache) {
      const recheck = domainCache.get(cacheKey);
      if (recheck) {
        return {
          ...recheck,
          cached: true,
        };
      }
    }

    return await globalDomainSemaphore.run(async () => {
      const started = performance.now();
      const checkedAt = new Date().toISOString();

      const [dns, emailAuth, ssl, security, rdap, redirect] = await Promise.all([
        checkDns(domain, MODULE_TIMEOUT_BUDGETS.dns),
        checkEmailAuth(domain, {
          dkimSelector: selector,
          timeoutMs: MODULE_TIMEOUT_BUDGETS.emailAuth,
        }),
        checkSsl(domain, MODULE_TIMEOUT_BUDGETS.ssl),
        checkSecurity(domain, MODULE_TIMEOUT_BUDGETS.security),
        checkRdap(domain, MODULE_TIMEOUT_BUDGETS.rdap),
        checkRedirect(domain, MODULE_TIMEOUT_BUDGETS.redirect),
      ]);

      // Keep security.mtaSts synchronized with full DNS + HTTPS MTA-STS evaluation from emailAuth
      const syncedSecurity = {
        ...security,
        mtaSts: {
          status: emailAuth.mtaSts.status,
          present: emailAuth.mtaSts.present,
          record: emailAuth.mtaSts.record,
          mode: emailAuth.mtaSts.mode,
          policyPresent: emailAuth.mtaSts.policyPresent,
        },
      };

      // Surface CAA & honest DNSSEC status on dns without duplicate resolver queries
      const syncedDns = {
        ...dns,
        caa: syncedSecurity.caa,
        dnssecPresence: {
          status: syncedSecurity.dnssec.status,
          scopeLabel:
            syncedSecurity.dnssec.adFlag !== null
              ? 'DNSSEC Validation (DoH AD Flag + DS/DNSKEY)'
              : 'DNSSEC Record Presence (DS/DNSKEY)',
          hasDsRecord: syncedSecurity.dnssec.hasDsRecord,
          hasDnskeyRecord: syncedSecurity.dnssec.hasDnskeyRecord,
          validatedAdFlag: syncedSecurity.dnssec.adFlag,
          notes: syncedSecurity.dnssec.notes,
        },
      };

      const bundle = {
        domain,
        checkedAt,
        dns: syncedDns,
        emailAuth,
        ssl,
        security: syncedSecurity,
        rdap,
        redirect,
      };

      const scoring = evaluateDomainScoring(bundle);
      const findings = buildDiagnosticFindings(bundle);

      const result: DomainDiagnosticResult = {
        domain,
        checkedAt,
        cached: false,
        durationMs: Math.round(performance.now() - started),
        overallStatus: scoring.overallStatus,
        score: scoring.overallScore ?? 0,
        scoring,
        findings,
        dns: syncedDns,
        emailAuth,
        ssl,
        security: syncedSecurity,
        rdap,
        redirect,
      };

      domainCache.set(cacheKey, result);
      return result;
    });
  });

  return shared ? { ...value, cached: true } : value;
}
