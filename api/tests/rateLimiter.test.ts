import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  BoundedLRU,
  DomainQuotaEngine,
  GlobalDomainSemaphore,
  IpConcurrencyLock,
  computeSubnetKey,
  extractClientIp,
  verifyOriginSecret,
} from '../src/middleware/rateLimiter.js';
import { Singleflight, domainCache } from '../src/scanner.js';
import { verifyTurnstileToken } from '../src/utils/turnstile.js';
import { buildServer } from '../src/server.js';

describe('BoundedLRU (O(1) Map-Backed Eviction)', () => {
  it('evicts the least-recently-used key in O(1) when maxEntries is exceeded', () => {
    const lru = new BoundedLRU<string, number>(3);
    lru.set('a', 1);
    lru.set('b', 2);
    lru.set('c', 3);

    // Refresh 'a' so 'b' becomes the least-recently-used key
    assert.equal(lru.get('a'), 1);

    lru.set('d', 4);
    assert.equal(lru.size, 3);
    assert.equal(lru.evictions, 1);
    assert.equal(lru.get('b'), undefined);
    assert.equal(lru.get('a'), 1);
    assert.equal(lru.get('c'), 3);
    assert.equal(lru.get('d'), 4);

    // Spray 500 keys into a 3-slot LRU -> size never exceeds 3
    for (let i = 0; i < 500; i++) {
      lru.set(`ip-${i}`, i);
    }
    assert.equal(lru.size, 3);
    assert.equal(lru.evictions, 501);
  });
});

describe('Dual-Key Domain-Budget Weighted Sliding Window', () => {
  it('blocks at domain #31/hour and recovers cleanly as the window rolls forward', () => {
    const HOUR_MS = 60 * 60 * 1000;
    const engine = new DomainQuotaEngine({
      maxEntries: 100,
      maxDomainsPerRequest: 10,
      ipHourlyLimit: 30,
      ipDailyLimit: 60,
      subnetHourlyLimit: 120,
      hourWindowMs: HOUR_MS,
      dayWindowMs: 24 * HOUR_MS,
    });

    const t0 = 1_700_000_000_000 - (1_700_000_000_000 % HOUR_MS); // exact hour boundary
    const ip = '203.0.113.10';

    // 3 batches of 10 domains = 30 domains consumed
    assert.equal(engine.consume(ip, 10, t0 + 1_000).allowed, true);
    assert.equal(engine.consume(ip, 10, t0 + 2_000).allowed, true);
    const third = engine.consume(ip, 10, t0 + 3_000);
    assert.equal(third.allowed, true);
    assert.equal(third.remaining, 0);

    // Domain #31 in the same hour MUST be blocked with Retry-After > 0
    const blocked = engine.consume(ip, 1, t0 + 4_000);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.reason, 'IP_HOURLY_LIMIT');
    assert.ok(blocked.retryAfterSec > 0);

    // Roll into next hour at 50% elapsed -> weighted prevCount = 30 * 0.5 = 15 -> 10 domains allowed, then 5 allowed, then #16 blocked
    const halfNextHour = t0 + HOUR_MS + HOUR_MS / 2;
    const recovered10 = engine.consume(ip, 10, halfNextHour);
    assert.equal(recovered10.allowed, true);
    assert.equal(recovered10.remaining, 5);

    const recovered5 = engine.consume(ip, 5, halfNextHour + 1_000);
    assert.equal(recovered5.allowed, true);

    const blockedAgain = engine.consume(ip, 1, halfNextHour + 2_000);
    assert.equal(blockedAgain.allowed, false);
    assert.equal(blockedAgain.reason, 'IP_HOURLY_LIMIT');

    // Roll 2 full hours forward -> hourly window fully resets to 0
    const twoHoursLater = t0 + 3 * HOUR_MS + 10_000;
    const fresh = engine.consume(ip, 10, twoHoursLater);
    assert.equal(fresh.allowed, true);
  });

  it('enforces /24 IPv4 and canonical /48 IPv6 subnet budgets and ignores X-Forwarded-For', () => {
    assert.equal(computeSubnetKey('203.0.113.42'), '203.0.113.0/24');
    assert.equal(computeSubnetKey('::ffff:203.0.113.99'), '203.0.113.0/24');
    assert.equal(computeSubnetKey('2001:db8::1'), '2001:0db8:0000::/48');
    assert.equal(computeSubnetKey('2001:0db8:0:abcd::99'), '2001:0db8:0000::/48');

    // Never trust X-Forwarded-For in production
    const prodIp = extractClientIp(
      { headers: { 'x-forwarded-for': '1.2.3.4' }, ip: '10.0.0.1' },
      true
    );
    assert.equal(prodIp, null);

    const cfIp = extractClientIp(
      { headers: { 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '1.2.3.4' }, ip: '10.0.0.1' },
      true
    );
    assert.equal(cfIp, '198.51.100.7');

    // Subnet cap: 120 domains/hr across rotating IPs in same /24
    const engine = new DomainQuotaEngine({
      ipHourlyLimit: 30,
      ipDailyLimit: 60,
      subnetHourlyLimit: 120,
    });
    const now = 1_700_000_000_000;
    for (let host = 1; host <= 4; host++) {
      // 4 different IPs in 198.51.100.0/24 x 30 domains = 120 domains
      assert.equal(engine.consume(`198.51.100.${host}`, 10, now).allowed, true);
      assert.equal(engine.consume(`198.51.100.${host}`, 10, now).allowed, true);
      assert.equal(engine.consume(`198.51.100.${host}`, 10, now).allowed, true);
    }
    // 5th IP in same /24 hits SUBNET_HOURLY_LIMIT immediately
    const subnetBlocked = engine.consume('198.51.100.5', 1, now);
    assert.equal(subnetBlocked.allowed, false);
    assert.equal(subnetBlocked.reason, 'SUBNET_HOURLY_LIMIT');
  });
});

describe('Per-IP Concurrency Lock & Global Domain Semaphore', () => {
  it('blocks parallel requests from the same IP and releases cleanly even when a scan throws', async () => {
    const lock = new IpConcurrencyLock();
    const ip = '203.0.113.50';

    assert.equal(lock.tryAcquire(ip), true);
    // Parallel second request from same IP rejected immediately
    assert.equal(lock.tryAcquire(ip), false);
    // Different IP is unaffected
    assert.equal(lock.tryAcquire('203.0.113.51'), true);
    lock.release('203.0.113.51');

    // Simulate a scan throwing inside try/finally
    await assert.rejects(async () => {
      try {
        throw new Error('upstream boom');
      } finally {
        lock.release(ip);
      }
    }, /upstream boom/);

    // Lock MUST be released so the IP can scan again
    assert.equal(lock.size, 0);
    assert.equal(lock.tryAcquire(ip), true);
    lock.release(ip);
  });

  it('caps global concurrent domains strictly at MAX_GLOBAL_CONCURRENT_DOMAINS', async () => {
    const sem = new GlobalDomainSemaphore(3, 50);
    let active = 0;
    let peak = 0;

    await Promise.all(
      Array.from({ length: 12 }, () =>
        sem.run(async () => {
          active++;
          peak = Math.max(peak, active);
          await new Promise((r) => setTimeout(r, 10));
          active--;
        })
      )
    );

    assert.equal(peak, 3);
    assert.equal(sem.active, 0);
  });
});

describe('Singleflight Request Coalescing', () => {
  it('coalesces 5 concurrent requests for the same domain into exactly 1 underlying scan execution', async () => {
    const sf = new Singleflight<{ domain: string; runId: number }>();
    let executions = 0;

    const results = await Promise.all(
      Array.from({ length: 5 }, () =>
        sf.do('example.com', async () => {
          executions++;
          await new Promise((r) => setTimeout(r, 25));
          return { domain: 'example.com', runId: executions };
        })
      )
    );

    assert.equal(executions, 1);
    assert.equal(sf.size, 0);
    for (const r of results) {
      assert.equal(r.value.domain, 'example.com');
      assert.equal(r.value.runId, 1);
    }
    const sharedCount = results.filter((r) => r.shared).length;
    assert.equal(sharedCount, 4);
  });
});

describe('Origin Lock (X-Origin-Secret) & Strict Turnstile Verification', () => {
  it('verifies X-Origin-Secret in constant time and rejects missing/wrong secrets with 403', async () => {
    const secret = 'super-secret-origin-token-9f8e7d6c';
    assert.equal(verifyOriginSecret(secret, secret), true);
    assert.equal(verifyOriginSecret('wrong-secret', secret), false);
    assert.equal(verifyOriginSecret('', secret), false);
    assert.equal(verifyOriginSecret(undefined, secret), false);

    const app = await buildServer({
      skipRemoteBootstrap: true,
      logger: false,
      isProduction: true,
      originSecret: secret,
      allowedOrigin: 'https://domainschecker.net',
    });

    try {
      // /health stays exempt from Origin Lock for Render health probes
      const health = await app.inject({ method: 'GET', url: '/health' });
      assert.equal(health.statusCode, 200);

      // Missing X-Origin-Secret -> 403 Forbidden
      const missingSecret = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        headers: { 'cf-connecting-ip': '203.0.113.9' },
        payload: { domains: 'example.com' },
      });
      assert.equal(missingSecret.statusCode, 403);

      // Wrong X-Origin-Secret -> 403 Forbidden
      const wrongSecret = await app.inject({
        method: 'GET',
        url: '/api/v1/check?domain=example.com',
        headers: {
          'x-origin-secret': 'bad-secret',
          'cf-connecting-ip': '203.0.113.9',
        },
      });
      assert.equal(wrongSecret.statusCode, 403);

      // Valid X-Origin-Secret passes Origin Lock (reaches domain validation -> 400 on invalid localhost)
      const validSecret = await app.inject({
        method: 'GET',
        url: '/api/v1/check?domain=localhost',
        headers: {
          'x-origin-secret': secret,
          'cf-connecting-ip': '203.0.113.9',
        },
      });
      assert.equal(validSecret.statusCode, 400);

      // Valid X-Origin-Secret WITHOUT CF-Connecting-IP in production -> 403 (never trusts XFF)
      const missingCfIp = await app.inject({
        method: 'GET',
        url: '/api/v1/check?domain=localhost',
        headers: {
          'x-origin-secret': secret,
          'x-forwarded-for': '203.0.113.9',
        },
      });
      assert.equal(missingCfIp.statusCode, 403);
    } finally {
      await app.close();
    }
  });

  it('strictly enforces Turnstile hostname === domainschecker.net and action === scan', async () => {
    const wrongAction = await verifyTurnstileToken('tok-1', '203.0.113.1', {
      secretKey: 'sec',
      expectedHostnames: ['domainschecker.net'],
      expectedAction: 'scan',
      fetcher: async () => ({
        success: true,
        hostname: 'domainschecker.net',
        action: 'login',
      }),
    });
    assert.equal(wrongAction.ok, false);
    assert.deepEqual(wrongAction.errorCodes, ['action-mismatch']);

    const wrongHost = await verifyTurnstileToken('tok-2', '203.0.113.1', {
      secretKey: 'sec',
      expectedHostnames: ['domainschecker.net'],
      expectedAction: 'scan',
      fetcher: async () => ({
        success: true,
        hostname: 'evil.example',
        action: 'scan',
      }),
    });
    assert.equal(wrongHost.ok, false);
    assert.deepEqual(wrongHost.errorCodes, ['hostname-mismatch']);

    const valid = await verifyTurnstileToken('tok-3', '203.0.113.1', {
      secretKey: 'sec',
      expectedHostnames: ['domainschecker.net'],
      expectedAction: 'scan',
      fetcher: async () => ({
        success: true,
        hostname: 'domainschecker.net',
        action: 'scan',
      }),
    });
    assert.equal(valid.ok, true);
  });
});

describe('Live Quota Visibility (GET /api/quota & X-Quota-* Headers)', () => {
  it('peek / GET /api/quota never decrements quota, invalid scans never decrement, and valid scans decrement by exact domain count', async () => {
    const secret = 'quota-test-origin-secret';
    const ip = '203.0.113.77';

    const app = await buildServer({
      skipRemoteBootstrap: true,
      logger: false,
      isProduction: true,
      originSecret: secret,
      allowedOrigin: 'https://domainschecker.net',
      domainRunner: async (domain: string) =>
        ({
          domain,
          checkedAt: new Date().toISOString(),
          cached: false,
          durationMs: 1,
          overallStatus: 'PASS',
          score: 100,
        }) as unknown as Awaited<ReturnType<typeof import('../src/scanner.js').runDomainDiagnostics>>,
    });

    try {
      // 1. Calling GET /api/quota 5 times in a row MUST NOT decrement remaining counts
      for (let i = 0; i < 5; i++) {
        const res = await app.inject({
          method: 'GET',
          url: '/api/quota',
          headers: {
            'x-origin-secret': secret,
            'cf-connecting-ip': ip,
          },
        });
        assert.equal(res.statusCode, 200);
        assert.equal(res.headers['cache-control'], 'no-store');
        const body = res.json() as {
          perScanLimit: number;
          hour: { remaining: number; limit: number; resetAt: number };
          day: { remaining: number; limit: number; resetAt: number };
        };
        assert.equal(body.perScanLimit, 10);
        assert.equal(body.hour.remaining, 10);
        assert.equal(body.hour.limit, 10);
        assert.ok(body.hour.resetAt > Date.now() - 1_000);
        assert.equal(body.day.remaining, 10);
        assert.equal(body.day.limit, 10);
        assert.ok(body.day.resetAt > Date.now() - 1_000);
      }

      // 2. Submitting invalid input (valid.length === 0) returns 400 and does NOT decrement quota
      const invalidScan = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        headers: {
          'x-origin-secret': secret,
          'cf-connecting-ip': ip,
        },
        payload: {
          domains: '1. Apple\n6. TSMC (Taiwan Semiconductor)\n8. Meta Platforms',
        },
      });
      assert.equal(invalidScan.statusCode, 400);

      const quotaAfterInvalid = await app.inject({
        method: 'GET',
        url: '/api/quota',
        headers: {
          'x-origin-secret': secret,
          'cf-connecting-ip': ip,
        },
      });
      const invalidBody = quotaAfterInvalid.json() as {
        hour: { remaining: number };
        day: { remaining: number };
      };
      assert.equal(invalidBody.hour.remaining, 10);
      assert.equal(invalidBody.day.remaining, 10);

      // 3. Submitting 4 valid domains decrements both hour and day remaining by exactly 4 and returns all 6 X-Quota-* headers
      const validScan = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        headers: {
          'x-origin-secret': secret,
          'cf-connecting-ip': ip,
          origin: 'https://domainschecker.net',
        },
        payload: {
          domains: [
            'https://stripe.com/docs',
            'founder@example.com',
            'vercel.com',
            'cloudflare.com',
            'stripe.com', // duplicate -> must NOT consume quota
            '6. TSMC (Taiwan Semiconductor)', // ignored -> must NOT consume quota
          ].join('\n'),
        },
      });

      assert.equal(validScan.statusCode, 200);
      assert.equal(validScan.headers['x-quota-hour-remaining'], '6');
      assert.equal(validScan.headers['x-quota-hour-limit'], '10');
      assert.ok(Number(validScan.headers['x-quota-hour-reset']) > 0);
      assert.equal(validScan.headers['x-quota-day-remaining'], '6');
      assert.equal(validScan.headers['x-quota-day-limit'], '10');
      assert.ok(Number(validScan.headers['x-quota-day-reset']) > 0);

      // Verify CORS exposes all 6 X-Quota-* headers
      const exposed = String(validScan.headers['access-control-expose-headers'] ?? '');
      for (const h of [
        'X-Quota-Hour-Remaining',
        'X-Quota-Hour-Limit',
        'X-Quota-Hour-Reset',
        'X-Quota-Day-Remaining',
        'X-Quota-Day-Limit',
        'X-Quota-Day-Reset',
      ]) {
        assert.ok(exposed.includes(h), `Expected Access-Control-Expose-Headers to include ${h}, got: ${exposed}`);
      }

      // Confirm GET /api/quota reflects 6/10 and 6/10
      const quotaAfterValid = await app.inject({
        method: 'GET',
        url: '/api/quota',
        headers: {
          'x-origin-secret': secret,
          'cf-connecting-ip': ip,
        },
      });
      const afterBody = quotaAfterValid.json() as {
        hour: { remaining: number; limit: number };
        day: { remaining: number; limit: number };
      };
      assert.equal(afterBody.hour.remaining, 6);
      assert.equal(afterBody.hour.limit, 10);
      assert.equal(afterBody.day.remaining, 6);
      assert.equal(afterBody.day.limit, 10);

      // 4. With 6 left today -> requesting 7 domains must return 429 WITHOUT decrementing the 6 left
      const overQuota = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        headers: { 'x-origin-secret': secret, 'cf-connecting-ip': ip },
        payload: { domains: Array.from({ length: 7 }, (_, i) => `q${i}.com`).join('\n') },
      });
      assert.equal(overQuota.statusCode, 429);
      assert.equal(overQuota.headers['x-quota-hour-remaining'], '6');
      assert.equal(overQuota.headers['x-quota-hour-limit'], '10');
      assert.ok(Number(overQuota.headers['x-quota-hour-reset']) > 0);
      assert.equal(overQuota.headers['x-quota-day-remaining'], '6');
      assert.equal(overQuota.headers['x-quota-day-limit'], '10');
      assert.ok(Number(overQuota.headers['x-quota-day-reset']) > 0);
    } finally {
      await app.close();
    }
  });

  it('does not burn daily quota when re-scanning domains already in the server LRU cache', async () => {
    const secret = 'cache-quota-secret';
    const ip = '203.0.113.88';
    const cachedDomain = 'cached-repeat-test.com';
    const freshDomain = 'fresh-second-test.com';

    domainCache.delete(cachedDomain);
    domainCache.delete(freshDomain);

    const app = await buildServer({
      skipRemoteBootstrap: true,
      logger: false,
      isProduction: true,
      originSecret: secret,
      allowedOrigin: 'https://domainschecker.net',
      domainRunner: async (domain: string) => {
        const result = {
          domain,
          checkedAt: new Date().toISOString(),
          cached: false,
          durationMs: 1,
          overallStatus: 'PASS',
          score: 100,
        } as unknown as Awaited<ReturnType<typeof import('../src/scanner.js').runDomainDiagnostics>>;
        domainCache.set(domain, result);
        return result;
      },
    });

    try {
      // First scan of cachedDomain -> uncached -> consumes 1 credit (10 -> 9)
      const first = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        headers: { 'x-origin-secret': secret, 'cf-connecting-ip': ip },
        payload: { domains: cachedDomain },
      });
      assert.equal(first.statusCode, 200);
      assert.equal(first.headers['x-quota-day-remaining'], '9');

      // Re-scanning the exact same cached domain 10 times MUST consume 0 additional credits
      for (let i = 0; i < 10; i++) {
        const repeat = await app.inject({
          method: 'POST',
          url: '/api/v1/scan',
          headers: { 'x-origin-secret': secret, 'cf-connecting-ip': ip },
          payload: { domains: cachedDomain },
        });
        assert.equal(repeat.statusCode, 200);
        assert.equal(repeat.headers['x-quota-day-remaining'], '9');
      }

      // Mixed batch: 1 cached + 1 uncached -> consumes only 1 credit (9 -> 8)
      const mixed = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        headers: { 'x-origin-secret': secret, 'cf-connecting-ip': ip },
        payload: { domains: `${cachedDomain}\n${freshDomain}` },
      });
      assert.equal(mixed.statusCode, 200);
      assert.equal(mixed.headers['x-quota-day-remaining'], '8');
    } finally {
      domainCache.delete(cachedDomain);
      domainCache.delete(freshDomain);
      await app.close();
    }
  });
});
