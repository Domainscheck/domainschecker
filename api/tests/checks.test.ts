import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { resolveSpfGraph, parseDmarcRecord, type TxtLookupFn } from '../src/checks/emailAuth.js';
import { traceRedirectChain, type HopFetcherFn } from '../src/checks/redirect.js';
import { isPrivateOrReservedIp } from '../src/utils/networkGuard.js';
import { buildServer } from '../src/server.js';
import { computeOverallAndScore } from '../src/scanner.js';
import { normalizeRdapTarget, PerHostThrottle } from '../src/checks/rdap.js';

describe('SPF Recursive DFS Resolver', () => {
  it('detects circular include/redirect loops in O(V + E)', async () => {
    const records: Record<string, string[]> = {
      'a.example': ['v=spf1 include:b.example -all'],
      'b.example': ['v=spf1 include:c.example ~all'],
      'c.example': ['v=spf1 include:a.example -all'],
    };
    const lookup: TxtLookupFn = async (host) => records[host] ?? [];

    const result = await resolveSpfGraph('a.example', lookup);
    assert.equal(result.status, 'FAIL');
    assert.equal(result.loopDetected, true);
    assert.deepEqual(result.loopPath, ['a.example', 'b.example', 'c.example', 'a.example']);
  });

  it('short-circuits immediately when DNS lookups exceed RFC 7208 limit of 10', async () => {
    const records: Record<string, string[]> = {
      'root.example': [
        'v=spf1 include:s1.example include:s2.example include:s3.example include:s4.example include:s5.example include:s6.example -all',
      ],
      's1.example': ['v=spf1 a mx include:s7.example ~all'],
      's2.example': ['v=spf1 a mx include:s8.example ~all'],
      's3.example': ['v=spf1 a mx ~all'],
      's7.example': ['v=spf1 ip4:1.2.3.4 ~all'],
      's8.example': ['v=spf1 ip4:5.6.7.8 ~all'],
    };

    let callCount = 0;
    const lookup: TxtLookupFn = async (host) => {
      callCount++;
      return records[host] ?? [];
    };

    const result = await resolveSpfGraph('root.example', lookup);
    assert.equal(result.status, 'FAIL');
    assert.ok(result.lookupCount > 10);
    assert.ok(callCount < 10, `Expected short-circuit, got ${callCount} TXT calls`);
  });

  it('passes valid SPF chain under 10 lookups with -all', async () => {
    const records: Record<string, string[]> = {
      'good.example': ['v=spf1 include:_spf.google.com ip4:203.0.113.10 -all'],
      '_spf.google.com': ['v=spf1 include:_netblocks.google.com ~all'],
      '_netblocks.google.com': ['v=spf1 ip4:142.250.0.0/15 ~all'],
    };
    const lookup: TxtLookupFn = async (host) => records[host] ?? [];

    const result = await resolveSpfGraph('good.example', lookup);
    assert.equal(result.status, 'PASS');
    assert.equal(result.lookupCount, 2);
    assert.equal(result.allQualifier, '-all');
    assert.equal(result.loopDetected, false);
  });
});

describe('DMARC Parser', () => {
  it('flags p=none as WARN, missing as FAIL, and p=reject as PASS', () => {
    assert.equal(parseDmarcRecord([]).status, 'FAIL');
    assert.equal(parseDmarcRecord(['v=DMARC1; p=none; rua=mailto:d@e.com']).status, 'WARN');
    assert.equal(parseDmarcRecord(['v=DMARC1; p=reject; pct=100; rua=mailto:d@e.com']).status, 'PASS');
  });
});

describe('Redirect Chain Tracer', () => {
  it('detects redirect loops in O(H)', async () => {
    const fetcher: HopFetcherFn = async (url) => {
      if (url === 'http://loop.example/') {
        return { statusCode: 301, location: 'https://loop.example/', durationMs: 12 };
      }
      return { statusCode: 301, location: 'http://loop.example/', durationMs: 12 };
    };

    const controller = new AbortController();
    const res = await traceRedirectChain('loop.example', fetcher, controller.signal);
    assert.equal(res.status, 'FAIL');
    assert.equal(res.loopDetected, true);
  });

  it('flags missing HTTP to HTTPS upgrade as WARN', async () => {
    const fetcher: HopFetcherFn = async () => ({
      statusCode: 200,
      location: null,
      durationMs: 15,
    });

    const controller = new AbortController();
    const res = await traceRedirectChain('plain.example', fetcher, controller.signal);
    assert.equal(res.status, 'WARN');
    assert.equal(res.upgradesToHttps, false);
  });

  it('passes clean HTTP -> HTTPS 301 -> 200 chain', async () => {
    const fetcher: HopFetcherFn = async (url) => {
      if (url.startsWith('http://')) {
        return { statusCode: 301, location: 'https://clean.example/', durationMs: 10 };
      }
      return { statusCode: 200, location: null, durationMs: 20 };
    };

    const controller = new AbortController();
    const res = await traceRedirectChain('clean.example', fetcher, controller.signal);
    assert.equal(res.status, 'PASS');
    assert.equal(res.upgradesToHttps, true);
    assert.equal(res.hopCount, 1);
    assert.equal(res.finalStatusCode, 200);
  });
});

describe('Network Guard & Fastify API Contract', () => {
  it('blocks private and reserved IPv4/IPv6 ranges', () => {
    assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
    assert.equal(isPrivateOrReservedIp('10.0.0.5'), true);
    assert.equal(isPrivateOrReservedIp('192.168.1.1'), true);
    assert.equal(isPrivateOrReservedIp('::1'), true);
    assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);
    assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);
  });

  it('serves /health and validates bad requests on /api/v1/check and /api/v1/scan', async () => {
    const app = await buildServer({ skipRemoteBootstrap: true, logger: false });
    try {
      const health = await app.inject({ method: 'GET', url: '/health' });
      assert.equal(health.statusCode, 200);
      const body = health.json() as { status: string };
      assert.equal(body.status, 'ok');

      const badCheck = await app.inject({ method: 'GET', url: '/api/v1/check?domain=127.0.0.1' });
      assert.equal(badCheck.statusCode, 400);

      const badScan = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        payload: { domains: 'localhost\n192.168.0.1' },
      });
      assert.equal(badScan.statusCode, 400);
    } finally {
      await app.close();
    }
  });

  it('strictly enforces ALLOWED_ORIGIN CORS and Cloudflare Turnstile siteverify when configured', async () => {
    const app = await buildServer({
      skipRemoteBootstrap: true,
      logger: false,
      allowedOrigin: 'https://domainschecker.net,https://www.domainschecker.net',
      turnstileSecretKey: 'test-secret-key',
      turnstileFetcher: async (_secret, token) => ({
        success: token === 'valid-token-123',
        hostname: 'domainschecker.net',
        'error-codes': token === 'valid-token-123' ? [] : ['invalid-input-response'],
      }),
    });

    try {
      // Allowed origin gets Access-Control-Allow-Origin
      const allowedCors = await app.inject({
        method: 'GET',
        url: '/health',
        headers: { origin: 'https://domainschecker.net' },
      });
      assert.equal(allowedCors.headers['access-control-allow-origin'], 'https://domainschecker.net');

      // Disallowed origin does NOT get Access-Control-Allow-Origin
      const blockedCors = await app.inject({
        method: 'GET',
        url: '/health',
        headers: { origin: 'https://evil.example' },
      });
      assert.equal(blockedCors.headers['access-control-allow-origin'], undefined);

      // Missing Turnstile token -> 403 fail closed
      const missingToken = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        payload: { domains: 'example.com' },
      });
      assert.equal(missingToken.statusCode, 403);

      // Invalid Turnstile token -> 403 fail closed
      const invalidToken = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        payload: { domains: 'example.com', turnstileToken: 'bad-token' },
      });
      assert.equal(invalidToken.statusCode, 403);

      // Valid Turnstile token passes Turnstile gate and reaches domain validator (400 for invalid domain)
      const validToken = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        payload: { domains: 'localhost', turnstileToken: 'valid-token-123' },
      });
      assert.equal(validToken.statusCode, 400);
    } finally {
      await app.close();
    }
  });
});

describe('Score vs OverallStatus Consistency & RDAP Throttling', () => {
  it('never emits score 100 alongside WARN or FAIL', () => {
    const allPass = computeOverallAndScore(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'PASS']);
    assert.deepEqual(allPass, { overallStatus: 'PASS', score: 100 });

    // 5 PASS + 1 UNAVAILABLE must deduct score (< 100) and match WARN
    const partialUnavailable = computeOverallAndScore([
      'PASS',
      'PASS',
      'PASS',
      'PASS',
      'PASS',
      'UNAVAILABLE',
    ]);
    assert.equal(partialUnavailable.overallStatus, 'WARN');
    assert.ok(partialUnavailable.score < 100, `Expected < 100, got ${partialUnavailable.score}`);

    // 5 PASS + 1 WARN must be WARN and < 100
    const oneWarn = computeOverallAndScore(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'WARN']);
    assert.equal(oneWarn.overallStatus, 'WARN');
    assert.ok(oneWarn.score < 100);

    // Any FAIL caps score <= 69
    const oneFail = computeOverallAndScore(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'FAIL']);
    assert.equal(oneFail.overallStatus, 'FAIL');
    assert.ok(oneFail.score <= 69);

    // All UNAVAILABLE -> UNAVAILABLE, score 0
    const allUnavail = computeOverallAndScore([
      'UNAVAILABLE',
      'UNAVAILABLE',
      'UNAVAILABLE',
      'UNAVAILABLE',
      'UNAVAILABLE',
      'UNAVAILABLE',
    ]);
    assert.deepEqual(allUnavail, { overallStatus: 'UNAVAILABLE', score: 0 });
  });

  it('deduplicates subdomain apex targets and enforces per-RDAP-host concurrency <= 2 with stagger', async () => {
    assert.equal(normalizeRdapTarget('expired.badssl.com'), 'badssl.com');
    assert.equal(normalizeRdapTarget('wrong.host.badssl.com'), 'badssl.com');
    assert.equal(normalizeRdapTarget('sub.example.co.uk'), 'example.co.uk');

    const throttle = new PerHostThrottle(2, 40);
    const controller = new AbortController();
    let active = 0;
    let maxActive = 0;
    const startTimes: number[] = [];

    await Promise.all(
      [1, 2, 3, 4].map(() =>
        throttle.run('rdap.verisign.com', controller.signal, async () => {
          active++;
          maxActive = Math.max(maxActive, active);
          startTimes.push(Date.now());
          await new Promise((r) => setTimeout(r, 60));
          active--;
        })
      )
    );

    assert.ok(maxActive <= 2, `Expected max concurrency <= 2, observed ${maxActive}`);
    assert.ok(startTimes[1]! - startTimes[0]! >= 30, 'Expected stagger delay between starts');
  });
});
