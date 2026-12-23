import { PassThrough } from 'node:stream';
import { pathToFileURL } from 'node:url';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import cors from '@fastify/cors';
import {
  MAX_BULK_DOMAINS,
  sanitizeDkimSelector,
  sanitizeDomain,
  sanitizeDomainBatch,
} from './dsa/sanitizer.js';
import { sanitizePublicErrorMessage } from './utils/networkGuard.js';
import { runWorkerPool } from './dsa/workerPool.js';
import { rdapIndex } from './data/rdapIndex.js';
import { safeBrowsing } from './data/safeBrowsing.js';
import { threatIntel } from './data/threatIntel.js';
import { checkDnsThreatFilters } from './checks/dnsThreatFilters.js';
import {
  DomainQuotaEngine,
  IpConcurrencyLock,
  extractClientIp,
  verifyOriginSecret,
  type QuotaConfig,
  type QuotaSnapshot,
} from './middleware/rateLimiter.js';
import {
  areAllAvailabilityDomainsCached,
  isAvailabilityGroupId,
  isHistoryCached,
  lookupDomainHistory,
  parseAvailabilityQuery,
  runAvailabilitySearch,
  runPreBuyAudit,
  streamAvailabilitySearch,
  type AvailabilityStreamEvent,
} from './checks/availability.js';
import {
  isResearchCached,
  normalizeResearchQuery,
  runDomainResearch,
} from './checks/research.js';
import { SlidingWindowRateLimiter } from './dsa/rateLimiter.js';
import {
  domainCache,
  domainSingleflight,
  globalDomainSemaphore,
  isDomainCached,
  runDomainDiagnostics,
} from './scanner.js';
import { verifyTurnstileToken, type TurnstileFetchFn } from './utils/turnstile.js';
import type { StreamEvent } from './types/diagnostics.js';

const BULK_CONCURRENCY = 5;

/**
 * Strictly reads ALLOWED_ORIGIN from environment variables (comma-separated origins).
 * In production, fails closed if ALLOWED_ORIGIN is unset.
 * In local dev/test when ALLOWED_ORIGIN is unset, allows localhost:4321 / 127.0.0.1:4321 only.
 */
export function parseAllowedOrigins(override?: string, isProduction?: boolean): Set<string> {
  const raw = (override ?? process.env['ALLOWED_ORIGIN'] ?? '').trim();
  if (raw) {
    return new Set(
      raw
        .split(',')
        .map((o) => o.trim().replace(/\/+$/, ''))
        .filter(Boolean)
    );
  }

  if (isProduction ?? process.env['NODE_ENV'] === 'production') {
    return new Set<string>();
  }

  return new Set<string>(['http://localhost:4321', 'http://127.0.0.1:4321']);
}

export interface ServerOptions {
  skipRemoteBootstrap?: boolean;
  logger?: boolean;
  isProduction?: boolean;
  allowedOrigin?: string;
  originSecret?: string;
  turnstileSecretKey?: string;
  turnstileExpectedHostnames?: readonly string[];
  turnstileExpectedAction?: string;
  turnstileFetcher?: TurnstileFetchFn;
  quotaConfig?: QuotaConfig;
  domainRunner?: typeof runDomainDiagnostics;
}

function applyQuotaHeaders(reply: FastifyReply, quota: QuotaSnapshot): void {
  reply.header('X-Quota-Hour-Remaining', String(quota.hourRemaining));
  reply.header('X-Quota-Hour-Limit', String(quota.hourLimit));
  reply.header('X-Quota-Hour-Reset', String(quota.hourResetAt));
  reply.header('X-Quota-Day-Remaining', String(quota.dayRemaining));
  reply.header('X-Quota-Day-Limit', String(quota.dayLimit));
  reply.header('X-Quota-Day-Reset', String(quota.dayResetAt));
}

interface ScanBody {
  domains?: string | string[];
  dkimSelector?: string;
  turnstileToken?: string;
  'cf-turnstile-response'?: string;
}

export async function buildServer(options?: ServerOptions): Promise<FastifyInstance> {
  const isProduction = options?.isProduction ?? process.env['NODE_ENV'] === 'production';

  const app = Fastify({
    logger: options?.logger ?? process.env['NODE_ENV'] !== 'test',
    trustProxy: false, // Never trust spoofable X-Forwarded-For chains
    bodyLimit: 96 * 1024, // 96 KB max body size (50 KB input cap handled cleanly inside domainExtractor)
  });

  const executeDomainScan = options?.domainRunner ?? runDomainDiagnostics;

  const allowedOrigins = parseAllowedOrigins(options?.allowedOrigin, isProduction);
  await app.register(cors, {
    origin: (origin, cb) => {
      if (!origin) {
        cb(null, true);
        return;
      }
      const normalized = origin.trim().replace(/\/+$/, '');
      if (allowedOrigins.has(normalized)) {
        cb(null, true);
        return;
      }
      cb(null, false);
    },
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Accept', 'X-Turnstile-Token'],
    exposedHeaders: [
      'X-RateLimit-Limit',
      'X-RateLimit-Remaining',
      'Retry-After',
      'X-Quota-Hour-Remaining',
      'X-Quota-Hour-Limit',
      'X-Quota-Hour-Reset',
      'X-Quota-Day-Remaining',
      'X-Quota-Day-Limit',
      'X-Quota-Day-Reset',
    ],
  });

  const originSecret = (options?.originSecret ?? process.env['ORIGIN_SECRET'] ?? '').trim();
  const originLockEnforced = Boolean(originSecret) || isProduction;

  // Zero-trust Origin Lock: block direct Render bypass on all /api/* routes (exempt /health & OPTIONS)
  app.addHook('onRequest', async (request, reply) => {
    if (request.method === 'OPTIONS') return;
    const path = request.url.split('?')[0] ?? '';
    if (!path.startsWith('/api/')) return;

    if (!originLockEnforced) return;

    if (!originSecret) {
      return reply.code(403).send({
        error: 'ORIGIN_LOCK_MISCONFIGURED',
        message: 'Forbidden.',
      });
    }

    const provided = request.headers['x-origin-secret'];
    if (!verifyOriginSecret(provided, originSecret)) {
      return reply.code(403).send({
        error: 'FORBIDDEN_ORIGIN',
        message: 'Forbidden.',
      });
    }
  });

  const quotaEngine = new DomainQuotaEngine(options?.quotaConfig);
  const ipLock = new IpConcurrencyLock();
  const availabilityLimiter = new SlidingWindowRateLimiter({
    limit: 60,
    windowMs: 15 * 60 * 1000,
  });
  const reputationLimiter = new SlidingWindowRateLimiter({
    limit: 15,
    windowMs: 15 * 60 * 1000,
  });

  app.get('/health', async () => {
    const mem = process.memoryUsage();
    return {
      status: 'ok',
      service: 'domainschecker-api',
      uptimeSec: Math.round(process.uptime()),
      rssMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
      originLockEnforced,
      turnstileEnforced: Boolean(
        (options?.turnstileSecretKey ?? process.env['TURNSTILE_SECRET_KEY'] ?? '').trim()
      ),
      cache: domainCache.stats(),
      quota: quotaEngine.stats(),
      concurrency: {
        activeIps: ipLock.size,
        activeGlobalDomains: globalDomainSemaphore.active,
        queuedGlobalDomains: globalDomainSemaphore.queued,
        singleflightInFlight: domainSingleflight.size,
      },
      rdap: rdapIndex.status(),
      threatIntel: threatIntel.status(),
      safeBrowsing: safeBrowsing.status(),
    };
  });

  const handleQuotaPeek = async (request: FastifyRequest, reply: FastifyReply) => {
    const ip = extractClientIp(request, isProduction);
    if (!ip) {
      return reply.code(403).send({
        error: 'MISSING_CLIENT_IP',
        message: 'Forbidden.',
      });
    }

    const snapshot = quotaEngine.peek(ip);
    reply.header('Cache-Control', 'no-store');
    applyQuotaHeaders(reply, snapshot);
    return reply.code(200).send({
      perScanLimit: snapshot.perScanLimit,
      hour: {
        remaining: snapshot.hourRemaining,
        limit: snapshot.hourLimit,
        resetAt: snapshot.hourResetAt,
      },
      day: {
        remaining: snapshot.dayRemaining,
        limit: snapshot.dayLimit,
        resetAt: snapshot.dayResetAt,
      },
    });
  };

  app.get('/api/quota', handleQuotaPeek);
  app.get('/api/v1/quota', handleQuotaPeek);

  const handleAvailability = async (
    request: FastifyRequest<{ Querystring: { query?: string; domain?: string; stream?: string; group?: string } }>,
    reply: FastifyReply
  ) => {
    const ip = extractClientIp(request, isProduction);
    if (!ip) {
      return reply.code(403).send({
        error: 'MISSING_CLIENT_IP',
        message: 'Forbidden.',
      });
    }

    const rawQuery = request.query.query ?? request.query.domain;
    if (typeof rawQuery !== 'string' || !rawQuery.trim()) {
      return reply.code(400).send({
        error: 'MISSING_QUERY',
        message: 'Enter a brand name (like acme) or domain (like acme.com).',
      });
    }

    const rawGroup = request.query.group?.trim().toLowerCase();
    if (rawGroup && !isAvailabilityGroupId(rawGroup)) {
      return reply.code(400).send({
        error: 'INVALID_GROUP',
        message: 'Invalid extension group. Use popular, business, tech, shop, or creative.',
      });
    }
    const group = rawGroup && isAvailabilityGroupId(rawGroup) ? rawGroup : 'popular';

    const parsed = parseAvailabilityQuery(rawQuery, group);
    if (
      !parsed.ok ||
      !parsed.mode ||
      !parsed.normalizedQuery ||
      !parsed.primaryDomain ||
      !parsed.domains
    ) {
      return reply.code(400).send({
        error: 'INVALID_QUERY',
        message: parsed.reason ?? 'Enter a valid brand name or domain.',
      });
    }

    // Dedicated instant-search limiter (cache hits free; never blocked by ipLock)
    const allCached = areAllAvailabilityDomainsCached(parsed.domains);
    if (!allCached) {
      const rl = availabilityLimiter.consume(ip);
      reply.header('X-RateLimit-Limit', String(rl.limit));
      reply.header('X-RateLimit-Remaining', String(rl.remaining));
      if (!rl.allowed) {
        reply.header('Retry-After', String(rl.retryAfterSec));
        return reply.code(429).send({
          error: 'RATE_LIMITED',
          message: `Too many searches. Try again in ${rl.retryAfterSec} seconds.`,
          retryAfterSec: rl.retryAfterSec,
        });
      }
    }

    const accept = typeof request.headers.accept === 'string' ? request.headers.accept : '';
    const wantsStream = accept.includes('application/x-ndjson') || request.query.stream === '1';
    const searchInput = {
      mode: parsed.mode,
      normalizedQuery: parsed.normalizedQuery,
      primaryDomain: parsed.primaryDomain,
      domains: parsed.domains,
    };

    if (wantsStream) {
      const stream = new PassThrough();
      const reqAbort = new AbortController();
      const onReqClose = () => {
        if (!reply.raw.writableEnded) {
          reqAbort.abort();
        }
      };
      const onStreamClose = () => {
        reqAbort.abort();
      };
      request.raw.once('close', onReqClose);
      stream.once('close', onStreamClose);

      const writeEvent = (event: AvailabilityStreamEvent): void => {
        if (!stream.destroyed && !reqAbort.signal.aborted) {
          stream.write(`${JSON.stringify(event)}\n`);
        }
      };

      reply
        .code(200)
        .header('Content-Type', 'application/x-ndjson; charset=utf-8')
        .header('Cache-Control', 'no-store, no-transform')
        .header('X-Content-Type-Options', 'nosniff');

      void (async () => {
        try {
          await streamAvailabilitySearch(searchInput, writeEvent, {
            skipPrimaryHistory: true,
            signal: reqAbort.signal,
          });
        } finally {
          request.raw.removeListener('close', onReqClose);
          stream.removeListener('close', onStreamClose);
          if (!stream.destroyed) {
            stream.end();
          }
        }
      })();

      return reply.send(stream);
    }

    const result = await runAvailabilitySearch(searchInput, {
      skipPrimaryHistory: true,
    });
    reply.header('Cache-Control', 'public, max-age=60');
    return result;
  };

  app.get<{ Querystring: { query?: string; domain?: string; stream?: string; group?: string } }>(
    '/api/v1/availability',
    handleAvailability
  );
  app.get<{ Querystring: { query?: string; domain?: string; stream?: string; group?: string } }>(
    '/api/availability',
    handleAvailability
  );

  const handleAvailabilityHistory = async (
    request: FastifyRequest<{ Querystring: { domain?: string } }>,
    reply: FastifyReply
  ) => {
    const ip = extractClientIp(request, isProduction);
    if (!ip) {
      return reply.code(403).send({
        error: 'MISSING_CLIENT_IP',
        message: 'Forbidden.',
      });
    }

    const rawDomain = request.query.domain;
    if (typeof rawDomain !== 'string' || !rawDomain.trim()) {
      return reply.code(400).send({
        error: 'MISSING_DOMAIN',
        message: 'Query parameter ?domain=example.com is required.',
      });
    }

    const sanitized = sanitizeDomain(rawDomain);
    if (!sanitized.ok || !sanitized.domain) {
      return reply.code(400).send({
        error: 'INVALID_DOMAIN',
        message: sanitized.reason ?? 'Invalid domain name.',
      });
    }

    if (!isHistoryCached(sanitized.domain)) {
      const rl = availabilityLimiter.consume(ip);
      reply.header('X-RateLimit-Limit', String(rl.limit));
      reply.header('X-RateLimit-Remaining', String(rl.remaining));
      if (!rl.allowed) {
        reply.header('Retry-After', String(rl.retryAfterSec));
        return reply.code(429).send({
          error: 'RATE_LIMITED',
          message: `Too many history lookups. Try again in ${rl.retryAfterSec} seconds.`,
          retryAfterSec: rl.retryAfterSec,
        });
      }
    }

    const result = await lookupDomainHistory(sanitized.domain);
    reply.header('Cache-Control', result.history.status === 'unavailable' ? 'no-store' : 'public, max-age=300');
    return result;
  };

  app.get<{ Querystring: { domain?: string } }>(
    '/api/v1/availability/history',
    handleAvailabilityHistory
  );
  app.get<{ Querystring: { domain?: string } }>(
    '/api/availability/history',
    handleAvailabilityHistory
  );

  const handlePreBuy = async (
    request: FastifyRequest<{ Querystring: { domain?: string } }>,
    reply: FastifyReply
  ) => {
    const ip = extractClientIp(request, isProduction);
    if (!ip) {
      return reply.code(403).send({
        error: 'MISSING_CLIENT_IP',
        message: 'Forbidden.',
      });
    }

    const rawDomain = request.query.domain;
    if (typeof rawDomain !== 'string' || !rawDomain.trim()) {
      return reply.code(400).send({
        error: 'MISSING_DOMAIN',
        message: 'Query parameter ?domain=example.com is required.',
      });
    }

    const sanitized = sanitizeDomain(rawDomain);
    if (!sanitized.ok || !sanitized.domain) {
      return reply.code(400).send({
        error: 'INVALID_DOMAIN',
        message: sanitized.reason ?? 'Invalid domain name.',
      });
    }

    if (!safeBrowsing.isCached(sanitized.domain) || !isHistoryCached(sanitized.domain)) {
      const rl = reputationLimiter.consume(ip);
      reply.header('X-RateLimit-Limit', String(rl.limit));
      reply.header('X-RateLimit-Remaining', String(rl.remaining));
      if (!rl.allowed) {
        reply.header('Retry-After', String(rl.retryAfterSec));
        return reply.code(429).send({
          error: 'RATE_LIMITED',
          message: `Too many history and safety checks. Try again in ${rl.retryAfterSec} seconds.`,
          retryAfterSec: rl.retryAfterSec,
        });
      }
    }

    const result = await runPreBuyAudit(sanitized.domain);
    reply.header('Cache-Control', 'public, max-age=180');
    return result;
  };

  app.get<{ Querystring: { domain?: string } }>('/api/v1/prebuy', handlePreBuy);
  app.get<{ Querystring: { domain?: string } }>('/api/prebuy', handlePreBuy);

  const handleSafeBrowsing = async (
    request: FastifyRequest<{ Querystring: { domain?: string } }>,
    reply: FastifyReply
  ) => {
    const ip = extractClientIp(request, isProduction);
    if (!ip) {
      return reply.code(403).send({
        error: 'MISSING_CLIENT_IP',
        message: 'Forbidden.',
      });
    }

    const rawDomain = request.query.domain;
    if (typeof rawDomain !== 'string' || !rawDomain.trim()) {
      return reply.code(400).send({
        error: 'MISSING_DOMAIN',
        message: 'Query parameter ?domain=example.com is required.',
      });
    }

    const sanitized = sanitizeDomain(rawDomain);
    if (!sanitized.ok || !sanitized.domain) {
      return reply.code(400).send({
        error: 'INVALID_DOMAIN',
        message: sanitized.reason ?? 'Invalid domain name.',
      });
    }

    if (!safeBrowsing.isCached(sanitized.domain)) {
      const rl = reputationLimiter.consume(ip);
      reply.header('X-RateLimit-Limit', String(rl.limit));
      reply.header('X-RateLimit-Remaining', String(rl.remaining));
      if (!rl.allowed) {
        reply.header('Retry-After', String(rl.retryAfterSec));
        return reply.code(429).send({
          error: 'RATE_LIMITED',
          message: `Too many Safe Browsing checks. Try again in ${rl.retryAfterSec} seconds.`,
          retryAfterSec: rl.retryAfterSec,
        });
      }
    }

    const threat = threatIntel.check(sanitized.domain);
    const [sbResult, dnsFilterResult] = await Promise.all([
      safeBrowsing.check(sanitized.domain),
      checkDnsThreatFilters(sanitized.domain),
    ]);

    let verdict: 'clean' | 'flagged' | 'unavailable';
    let summary: string;
    if (
      sbResult.status === 'flagged' ||
      dnsFilterResult.status === 'blocked' ||
      threat.listed
    ) {
      verdict = 'flagged';
      const reasons: string[] = [];
      if (sbResult.status === 'flagged') reasons.push('Google Safe Browsing');
      if (dnsFilterResult.status === 'blocked') {
        reasons.push(...dnsFilterResult.blockedBy);
      }
      if (threat.listed) reasons.push(...threat.sources);
      summary = `Flagged by ${reasons.join(', ')}.`;
    } else if (
      sbResult.status === 'unavailable' &&
      dnsFilterResult.status === 'unavailable' &&
      !threat.loaded
    ) {
      verdict = 'unavailable';
      summary = 'Reputation providers did not respond. Verify manually via Google Transparency Report.';
    } else {
      verdict = 'clean';
      summary =
        sbResult.status === 'unavailable' && sbResult.provider === 'none'
          ? 'No flags found on free DNS threat filters or public malware/phishing feeds. Google Web Risk API is not configured.'
          : sbResult.status === 'unavailable'
            ? 'No flags found on free DNS threat filters or public feeds. Google Safe Browsing could not be checked live right now.'
            : 'No active malware, phishing, or DNS filter blocks found.';
    }

    reply.header('Cache-Control', 'public, max-age=180');
    return {
      domain: sanitized.domain,
      verdict,
      summary,
      virusTotalUrl: `https://www.virustotal.com/gui/domain/${encodeURIComponent(sanitized.domain)}`,
      safeBrowsing: sbResult,
      dnsThreatFilters: dnsFilterResult,
      threatIntel: {
        status: !threat.loaded ? 'unavailable' : threat.listed ? 'flagged' : 'clean',
        listed: threat.listed,
        sources: threat.sources,
        feedsChecked: threat.feedsChecked,
        note: !threat.loaded
          ? 'Public safety feeds (Phishing Army, OpenPhish, URLhaus) are still loading.'
          : threat.listed
            ? `Flagged on ${threat.sources.join(', ')}.`
            : `Not listed on ${threat.feedsChecked.join(', ')}.`,
      },
      checkedAt: new Date().toISOString(),
    };
  };

  app.get<{ Querystring: { domain?: string } }>('/api/v1/safe-browsing', handleSafeBrowsing);
  app.get<{ Querystring: { domain?: string } }>('/api/safe-browsing', handleSafeBrowsing);

  const handleResearch = async (
    request: FastifyRequest<{ Querystring: { domain?: string; query?: string } }>,
    reply: FastifyReply
  ) => {
    const ip = extractClientIp(request, isProduction);
    if (!ip) {
      return reply.code(403).send({
        error: 'MISSING_CLIENT_IP',
        message: 'Forbidden.',
      });
    }

    const raw = request.query.domain ?? request.query.query;
    if (typeof raw !== 'string' || !raw.trim()) {
      return reply.code(400).send({
        error: 'MISSING_DOMAIN',
        message: 'Query parameter ?domain=example.com is required.',
      });
    }

    const normalized = normalizeResearchQuery(raw);
    if (!normalized.ok || !normalized.domain) {
      return reply.code(400).send({
        error: 'INVALID_DOMAIN',
        message: normalized.reason ?? 'Invalid domain name.',
      });
    }

    if (!isResearchCached(normalized.domain)) {
      const rl = availabilityLimiter.consume(ip);
      reply.header('X-RateLimit-Limit', String(rl.limit));
      reply.header('X-RateLimit-Remaining', String(rl.remaining));
      if (!rl.allowed) {
        reply.header('Retry-After', String(rl.retryAfterSec));
        return reply.code(429).send({
          error: 'RATE_LIMITED',
          message: `Too many research lookups. Try again in ${rl.retryAfterSec} seconds.`,
          retryAfterSec: rl.retryAfterSec,
        });
      }
    }

    const result = await runDomainResearch(normalized.domain);
    reply.header('Cache-Control', 'public, max-age=120');
    return result;
  };

  app.get<{ Querystring: { domain?: string; query?: string } }>(
    '/api/v1/research',
    handleResearch
  );
  app.get<{ Querystring: { domain?: string; query?: string } }>(
    '/api/research',
    handleResearch
  );

  app.get<{ Querystring: { domain?: string; dkimSelector?: string } }>(
    '/api/v1/check',
    async (request, reply) => {
    const ip = extractClientIp(request, isProduction);
    if (!ip) {
      return reply.code(403).send({
        error: 'MISSING_CLIENT_IP',
        message: 'Forbidden.',
      });
    }

    const rawDomain = request.query.domain;
    if (typeof rawDomain !== 'string' || !rawDomain.trim()) {
      return reply.code(400).send({
        error: 'MISSING_DOMAIN',
        message: 'Query parameter ?domain=example.com is required.',
      });
    }

    const sanitized = sanitizeDomain(rawDomain);
    if (!sanitized.ok || !sanitized.domain) {
      return reply.code(400).send({
        error: 'INVALID_DOMAIN',
        message: sanitized.reason ?? 'Invalid domain name.',
      });
    }

    const selectorCheck = sanitizeDkimSelector(request.query.dkimSelector);
    if (!selectorCheck.ok) {
      return reply.code(400).send({
        error: 'INVALID_DKIM_SELECTOR',
        message: selectorCheck.reason ?? 'Invalid DKIM selector.',
      });
    }

    if (!ipLock.tryAcquire(ip)) {
      reply.header('Retry-After', '5');
      applyQuotaHeaders(reply, quotaEngine.peek(ip));
      return reply.code(429).send({
        error: 'CONCURRENT_SCAN_ACTIVE',
        message: 'An active scan is already running for your IP. Wait for it to finish.',
        retryAfterSec: 5,
      });
    }

    try {
      const alreadyCached = isDomainCached(sanitized.domain, selectorCheck.selector);
      if (alreadyCached) {
        const snapshot = quotaEngine.peek(ip);
        reply.header('X-RateLimit-Limit', String(snapshot.hourLimit));
        reply.header('X-RateLimit-Remaining', String(Math.min(snapshot.hourRemaining, snapshot.dayRemaining)));
        applyQuotaHeaders(reply, snapshot);
      } else {
        const decision = quotaEngine.consume(ip, 1);
        reply.header('X-RateLimit-Limit', String(decision.limit));
        reply.header('X-RateLimit-Remaining', String(decision.remaining));
        applyQuotaHeaders(reply, decision.quota);

        if (!decision.allowed) {
          reply.header('Retry-After', String(decision.retryAfterSec));
          return reply.code(429).send({
            error: 'RATE_LIMITED',
            reason: decision.reason,
            message: `Domain scan quota exceeded. Retry in ${decision.retryAfterSec}s.`,
            retryAfterSec: decision.retryAfterSec,
          });
        }
      }

      // Always use forced server LRU cache + Singleflight (ignore client Cache-Control/Pragma)
      const result = await executeDomainScan(sanitized.domain, {
        dkimSelector: selectorCheck.selector,
      });
      reply.header('Cache-Control', 'public, max-age=60');
      return result;
    } finally {
      ipLock.release(ip);
    }
  });

  const handleBulkScan = async (
    request: FastifyRequest<{ Body: ScanBody }>,
    reply: FastifyReply
  ) => {
    const ip = extractClientIp(request, isProduction);
    if (!ip) {
      return reply.code(403).send({
        error: 'MISSING_CLIENT_IP',
        message: 'Forbidden.',
      });
    }

    const body = request.body;

    // 1. Server-side Cloudflare Turnstile verification (strict success + hostname + action="scan")
    const headerToken = request.headers['x-turnstile-token'];
    const token =
      body?.turnstileToken ??
      body?.['cf-turnstile-response'] ??
      (typeof headerToken === 'string' ? headerToken : undefined);

    const turnstileCheck = await verifyTurnstileToken(token, ip, {
      secretKey: options?.turnstileSecretKey,
      expectedHostnames: options?.turnstileExpectedHostnames,
      expectedAction: options?.turnstileExpectedAction ?? 'scan',
      fetcher: options?.turnstileFetcher,
    });

    if (!turnstileCheck.ok) {
      return reply.code(403).send({
        error: 'TURNSTILE_FAILED',
        message: turnstileCheck.reason ?? 'Bot verification failed.',
        errorCodes: turnstileCheck.errorCodes ?? [],
      });
    }

    if (!body || (typeof body.domains !== 'string' && !Array.isArray(body.domains))) {
      return reply.code(400).send({
        error: 'INVALID_BODY',
        message: `Request body must contain "domains" as a newline/comma string or string[] (max ${MAX_BULK_DOMAINS}).`,
      });
    }

    const selectorCheck = sanitizeDkimSelector(body.dkimSelector);
    if (!selectorCheck.ok) {
      return reply.code(400).send({
        error: 'INVALID_DKIM_SELECTOR',
        message: selectorCheck.reason ?? 'Invalid DKIM selector.',
      });
    }

    // 2. Deduplicate and normalize domains BEFORE counting quota or scanning
    const batch = sanitizeDomainBatch(body.domains, MAX_BULK_DOMAINS);
    if (batch.valid.length === 0) {
      return reply.code(400).send({
        error: 'NO_VALID_DOMAINS',
        message: 'No valid public domains found in input.',
        invalid: batch.invalid.slice(0, MAX_BULK_DOMAINS),
      });
    }

    // 3. O(1) Per-IP Concurrency Lock (max 1 active scan per IP)
    if (!ipLock.tryAcquire(ip)) {
      reply.header('Retry-After', '5');
      applyQuotaHeaders(reply, quotaEngine.peek(ip));
      return reply.code(429).send({
        error: 'CONCURRENT_SCAN_ACTIVE',
        message: 'An active scan is already running for your IP. Wait for it to finish.',
        retryAfterSec: 5,
      });
    }

    // 4. Dual-Key Weighted Sliding-Window Domain Budget (10/req, 10/hr IP, 10/day IP, 30/hr subnet)
    // Cache hits cost zero outbound DNS/TLS/RDAP work and never burn the user's daily quota.
    const uncachedCount = batch.valid.filter(
      (domain) => !isDomainCached(domain, selectorCheck.selector)
    ).length;

    if (uncachedCount === 0) {
      const snapshot = quotaEngine.peek(ip);
      reply.header('X-RateLimit-Limit', String(snapshot.hourLimit));
      reply.header('X-RateLimit-Remaining', String(Math.min(snapshot.hourRemaining, snapshot.dayRemaining)));
      applyQuotaHeaders(reply, snapshot);
    } else {
      const decision = quotaEngine.consume(ip, uncachedCount);
      reply.header('X-RateLimit-Limit', String(decision.limit));
      reply.header('X-RateLimit-Remaining', String(decision.remaining));
      applyQuotaHeaders(reply, decision.quota);

      if (!decision.allowed) {
        ipLock.release(ip);
        reply.header('Retry-After', String(decision.retryAfterSec));
        return reply.code(429).send({
          error: 'RATE_LIMITED',
          reason: decision.reason,
          message: `Domain scan quota exceeded (${decision.limit} domains limit). Retry in ${decision.retryAfterSec}s.`,
          retryAfterSec: decision.retryAfterSec,
        });
      }
    }

    const stream = new PassThrough();
    const writeEvent = (event: StreamEvent): void => {
      if (!stream.destroyed) {
        stream.write(`${JSON.stringify(event)}\n`);
      }
    };

    const started = performance.now();

    reply
      .code(200)
      .header('Content-Type', 'application/x-ndjson; charset=utf-8')
      .header('Cache-Control', 'no-store, no-transform')
      .header('X-Content-Type-Options', 'nosniff');

    void (async () => {
      try {
        writeEvent({
          type: 'meta',
          total: batch.valid.length,
          domains: batch.valid,
          invalid: batch.invalid.slice(0, MAX_BULK_DOMAINS),
          truncatedCount: batch.truncatedCount,
          duplicateCount: batch.duplicateCount,
          startedAt: new Date().toISOString(),
        });

        let completed = 0;

        await runWorkerPool(batch.valid, BULK_CONCURRENCY, async (domain) => {
          try {
            // Forced server LRU cache + Singleflight (client Cache-Control / Pragma ignored)
            const res = await executeDomainScan(domain, {
              dkimSelector: selectorCheck.selector,
            });
            writeEvent({ type: 'result', data: res });
            completed++;
            return res;
          } catch (err) {
            const msg = sanitizePublicErrorMessage(
              err instanceof Error ? err.message : 'Diagnostic worker failed',
              'Diagnostic worker failed'
            );
            writeEvent({ type: 'error', domain, message: msg });
            return null;
          }
        });

        writeEvent({
          type: 'done',
          completed,
          durationMs: Math.round(performance.now() - started),
        });
      } finally {
        ipLock.release(ip);
        if (!stream.destroyed) {
          stream.end();
        }
      }
    })();

    return reply.send(stream);
  };

  app.post<{ Body: ScanBody }>('/api/v1/scan', handleBulkScan);
  app.post<{ Body: ScanBody }>('/api/scan', handleBulkScan);

  const skipBootstrap =
    options?.skipRemoteBootstrap ?? process.env['SKIP_REMOTE_BOOTSTRAP'] === 'true';

  if (!skipBootstrap) {
    void Promise.all([rdapIndex.initialize(false), threatIntel.initialize(false)]);
  }

  return app;
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const port = Number.parseInt(process.env['PORT'] ?? '8787', 10);
  const host = process.env['HOST'] ?? '0.0.0.0';

  const app = await buildServer();
  try {
    await app.listen({ port, host });
    app.log.info(`domainschecker API listening on http://${host}:${port}`);
  } catch (err) {
    app.log.error(err);
    process.exit(1);
  }
}
