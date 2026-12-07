import { PassThrough } from 'node:stream';
import { pathToFileURL } from 'node:url';
import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import cors from '@fastify/cors';
import { SlidingWindowRateLimiter } from './dsa/rateLimiter.js';
import { MAX_BULK_DOMAINS, sanitizeDomain, sanitizeDomainBatch } from './dsa/sanitizer.js';
import { runWorkerPool } from './dsa/workerPool.js';
import { rdapIndex } from './data/rdapIndex.js';
import { threatIntel } from './data/threatIntel.js';
import { domainCache, runDomainDiagnostics } from './scanner.js';
import { verifyTurnstileToken, type TurnstileFetchFn } from './utils/turnstile.js';
import type { StreamEvent } from './types/diagnostics.js';

const BULK_CONCURRENCY = 5;

function getClientIp(request: FastifyRequest): string {
  const cfIp = request.headers['cf-connecting-ip'];
  if (typeof cfIp === 'string' && cfIp.trim()) return cfIp.trim();

  const forwarded = request.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return first;
  }

  return request.ip || 'unknown';
}

/**
 * Strictly reads ALLOWED_ORIGIN from environment variables (comma-separated origins).
 * In production, fails closed if ALLOWED_ORIGIN is unset.
 * In local dev/test when ALLOWED_ORIGIN is unset, allows localhost:4321 / 127.0.0.1:4321 only.
 */
export function parseAllowedOrigins(override?: string): Set<string> {
  const raw = (override ?? process.env['ALLOWED_ORIGIN'] ?? '').trim();
  if (raw) {
    return new Set(
      raw
        .split(',')
        .map((o) => o.trim().replace(/\/+$/, ''))
        .filter(Boolean)
    );
  }

  if (process.env['NODE_ENV'] === 'production') {
    return new Set<string>();
  }

  return new Set<string>(['http://localhost:4321', 'http://127.0.0.1:4321']);
}

export interface ServerOptions {
  skipRemoteBootstrap?: boolean;
  logger?: boolean;
  allowedOrigin?: string;
  turnstileSecretKey?: string;
  turnstileFetcher?: TurnstileFetchFn;
}

export async function buildServer(options?: ServerOptions): Promise<FastifyInstance> {
  const app = Fastify({
    logger: options?.logger ?? process.env['NODE_ENV'] !== 'test',
    trustProxy: true,
    bodyLimit: 64 * 1024, // 64 KB max body size
  });

  const allowedOrigins = parseAllowedOrigins(options?.allowedOrigin);
  await app.register(cors, {
    origin: (origin, cb) => {
      // Non-browser clients (curl, server-to-server) omit Origin header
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
    exposedHeaders: ['X-RateLimit-Limit', 'X-RateLimit-Remaining', 'Retry-After'],
  });

  // Strict per-IP O(1) rate limiters per AGENTS.md:
  // - 5 bulk scans / 15 min on POST /api/v1/scan
  // - 20 requests / hour on GET /api/v1/check
  const scanLimiter = new SlidingWindowRateLimiter({
    limit: 5,
    windowMs: 15 * 60 * 1000,
  });

  const checkLimiter = new SlidingWindowRateLimiter({
    limit: 20,
    windowMs: 60 * 60 * 1000,
  });

  app.addHook('onClose', async () => {
    scanLimiter.destroy();
    checkLimiter.destroy();
  });

  app.get('/health', async () => {
    const mem = process.memoryUsage();
    return {
      status: 'ok',
      service: 'domainschecker-api',
      uptimeSec: Math.round(process.uptime()),
      rssMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
      turnstileEnforced: Boolean(
        (options?.turnstileSecretKey ?? process.env['TURNSTILE_SECRET_KEY'] ?? '').trim()
      ),
      cache: domainCache.stats(),
      rdap: rdapIndex.status(),
      threatIntel: threatIntel.status(),
    };
  });

  app.get<{ Querystring: { domain?: string; fresh?: string } }>(
    '/api/v1/check',
    async (request, reply) => {
      const ip = getClientIp(request);
      const decision = checkLimiter.consume(ip);

      reply.header('X-RateLimit-Limit', String(decision.limit));
      reply.header('X-RateLimit-Remaining', String(decision.remaining));

      if (!decision.allowed) {
        reply.header('Retry-After', String(decision.retryAfterSec));
        return reply.code(429).send({
          error: 'RATE_LIMITED',
          message: `Rate limit exceeded (20 requests / hour). Retry in ${decision.retryAfterSec}s.`,
          retryAfterSec: decision.retryAfterSec,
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

      const bypassCache = request.query.fresh === '1' || request.query.fresh === 'true';
      const result = await runDomainDiagnostics(sanitized.domain, { bypassCache });

      reply.header('Cache-Control', 'public, max-age=60');
      return result;
    }
  );

  app.post<{
    Body: {
      domains?: string | string[];
      fresh?: boolean;
      turnstileToken?: string;
      'cf-turnstile-response'?: string;
    };
  }>('/api/v1/scan', async (request, reply) => {
    const ip = getClientIp(request);
    const body = request.body;

    // 1. Enforce Cloudflare Turnstile (siteverify) when TURNSTILE_SECRET_KEY is configured
    const headerToken = request.headers['x-turnstile-token'];
    const token =
      body?.turnstileToken ??
      body?.['cf-turnstile-response'] ??
      (typeof headerToken === 'string' ? headerToken : undefined);

    const turnstileCheck = await verifyTurnstileToken(token, ip, {
      secretKey: options?.turnstileSecretKey,
      fetcher: options?.turnstileFetcher,
    });

    if (!turnstileCheck.ok) {
      return reply.code(403).send({
        error: 'TURNSTILE_FAILED',
        message: turnstileCheck.reason ?? 'Bot verification failed.',
        errorCodes: turnstileCheck.errorCodes ?? [],
      });
    }

    // 2. Enforce O(1) per-IP sliding-window rate limit (5 bulk scans / 15 min)
    const decision = scanLimiter.consume(ip);
    reply.header('X-RateLimit-Limit', String(decision.limit));
    reply.header('X-RateLimit-Remaining', String(decision.remaining));

    if (!decision.allowed) {
      reply.header('Retry-After', String(decision.retryAfterSec));
      return reply.code(429).send({
        error: 'RATE_LIMITED',
        message: `Bulk scan rate limit exceeded (5 scans / 15 min). Retry in ${decision.retryAfterSec}s.`,
        retryAfterSec: decision.retryAfterSec,
      });
    }

    if (!body || (typeof body.domains !== 'string' && !Array.isArray(body.domains))) {
      return reply.code(400).send({
        error: 'INVALID_BODY',
        message: `Request body must contain "domains" as a newline/comma string or string[] (max ${MAX_BULK_DOMAINS}).`,
      });
    }

    const batch = sanitizeDomainBatch(body.domains, MAX_BULK_DOMAINS);
    if (batch.valid.length === 0) {
      return reply.code(400).send({
        error: 'NO_VALID_DOMAINS',
        message: 'No valid public domains found in input.',
        invalid: batch.invalid.slice(0, 25),
      });
    }

    const bypassCache = body.fresh === true;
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
          invalid: batch.invalid.slice(0, 25),
          truncatedCount: batch.truncatedCount,
          duplicateCount: batch.duplicateCount,
          startedAt: new Date().toISOString(),
        });

        let completed = 0;

        await runWorkerPool(batch.valid, BULK_CONCURRENCY, async (domain) => {
          try {
            const res = await runDomainDiagnostics(domain, { bypassCache });
            writeEvent({ type: 'result', data: res });
            completed++;
            return res;
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Diagnostic worker failed';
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
        if (!stream.destroyed) {
          stream.end();
        }
      }
    })();

    return reply.send(stream);
  });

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
