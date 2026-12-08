import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { resolveSpfGraph, parseDmarcRecord, type TxtLookupFn } from '../src/checks/emailAuth.js';
import { traceRedirectChain, type HopFetcherFn } from '../src/checks/redirect.js';
import { isPrivateOrReservedIp } from '../src/utils/networkGuard.js';
import { buildServer } from '../src/server.js';
import { computeOverallAndScore } from '../src/scanner.js';
import { normalizeRdapTarget, PerHostThrottle } from '../src/checks/rdap.js';
import {
  checkDnsblForIps,
  isValidDnsblListingCode,
  parseSecurityHeadersFromResponse,
  reverseIpv4,
} from '../src/checks/security.js';
import { evaluateMxReadiness } from '../src/checks/dns.js';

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
  it('classifies missing as NOT_CONFIGURED, p=none as WARN, and p=reject as PASS', () => {
    assert.equal(parseDmarcRecord([]).status, 'NOT_CONFIGURED');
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
        action: 'scan',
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
  it('excludes UNAVAILABLE from earning points and never emits PASS on partial/unavailable scans', () => {
    const allPass = computeOverallAndScore(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'PASS']);
    assert.deepEqual(allPass, { overallStatus: 'PASS', score: 100 });

    // 5 PASS + 1 UNAVAILABLE: score reflects only completed checks (100), status is WARN (never misleading PASS)
    const partialUnavailable = computeOverallAndScore([
      'PASS',
      'PASS',
      'PASS',
      'PASS',
      'PASS',
      'UNAVAILABLE',
    ]);
    assert.equal(partialUnavailable.overallStatus, 'WARN');
    assert.equal(partialUnavailable.score, 100);

    // 5 PASS + 1 WARN must be WARN and < 100
    const oneWarn = computeOverallAndScore(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'WARN']);
    assert.equal(oneWarn.overallStatus, 'WARN');
    assert.ok(oneWarn.score < 100);

    // Any FAIL marks overallStatus FAIL and deducts proportionally without arbitrary hidden caps
    const oneFail = computeOverallAndScore(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'FAIL']);
    assert.equal(oneFail.overallStatus, 'FAIL');
    assert.equal(oneFail.score, 83);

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

describe('Phase 1 Checks: Mail-IP DNSBL, HTTP Security Headers & MX Readiness', () => {
  it('reverses IPv4 octets, detects 127.0.0.2 listings, and rejects 127.255.255.x resolver errors', async () => {
    assert.equal(reverseIpv4('203.0.113.42'), '42.113.0.203');
    assert.equal(reverseIpv4('not-an-ip'), null);

    assert.equal(isValidDnsblListingCode('127.0.0.2'), true);
    assert.equal(isValidDnsblListingCode('127.0.0.11'), true);
    assert.equal(isValidDnsblListingCode('127.255.255.254'), false);
    assert.equal(isValidDnsblListingCode('127.255.255.255'), false);

    const listed = await checkDnsblForIps(['203.0.113.55'], async (q) => {
      if (q === '55.113.0.203.bl.spamcop.net') return ['127.0.0.2'];
      if (q === '55.113.0.203.b.barracudacentral.org') return ['127.255.255.254'];
      throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
    });

    assert.equal(listed.status, 'FAIL');
    assert.equal(listed.hits.length, 1);
    assert.equal(listed.hits[0]?.list, 'bl.spamcop.net');
    assert.equal(listed.hits[0]?.code, '127.0.0.2');

    // Private IPs are skipped safely -> NOT_TESTED
    const skippedPrivate = await checkDnsblForIps(['127.0.0.1', '192.168.1.5'], async () => ['127.0.0.2']);
    assert.equal(skippedPrivate.status, 'NOT_TESTED');
    assert.equal(skippedPrivate.checkedIps.length, 0);

    // Single hit on UCEPROTECT Level 1 alone must be WARN, never FAIL
    const uceOnly = await checkDnsblForIps(['203.0.113.77'], async (q) => {
      if (q === '77.113.0.203.dnsbl-1.uceprotect.net') return ['127.0.0.2'];
      throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
    });
    assert.equal(uceOnly.status, 'WARN');
    assert.equal(uceOnly.hits.length, 1);
    assert.equal(uceOnly.hits[0]?.list, 'dnsbl-1.uceprotect.net');
  });

  it('parses HSTS, CSP, X-Frame-Options, and X-Content-Type-Options headers', () => {
    const full = parseSecurityHeadersFromResponse({
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'content-security-policy': "default-src 'self'",
      'x-frame-options': 'DENY',
      'x-content-type-options': 'nosniff',
    });
    assert.equal(full.hsts.status, 'PASS');
    assert.equal(full.httpHeaders.status, 'PASS');
    assert.equal(full.httpHeaders.missing.length, 0);

    const partial = parseSecurityHeadersFromResponse({
      'strict-transport-security': 'max-age=31536000',
    });
    assert.equal(partial.hsts.status, 'PASS');
    assert.equal(partial.httpHeaders.status, 'WARN');
    assert.deepEqual(partial.httpHeaders.missing, [
      'Content-Security-Policy',
      'X-Frame-Options',
      'X-Content-Type-Options',
    ]);
  });

  it('evaluates MX host resolution readiness accurately', () => {
    const deadMx = evaluateMxReadiness([
      {
        exchange: 'mail.dead.example',
        priority: 10,
        provider: null,
        resolvedIps: [],
        resolvable: false,
        tested: true,
      },
    ]);
    assert.equal(deadMx.status, 'FAIL');
    assert.deepEqual(deadMx.unresolvableHosts, ['mail.dead.example']);

    const nullMx = evaluateMxReadiness([
      {
        exchange: '',
        priority: 0,
        provider: null,
        resolvedIps: [],
        resolvable: false,
        tested: true,
      },
    ]);
    assert.equal(nullMx.status, 'INFO');
    assert.equal(nullMx.isNullMx, true);

    const healthyMx = evaluateMxReadiness([
      {
        exchange: 'aspmx.l.google.com',
        priority: 1,
        provider: 'Google Workspace',
        resolvedIps: ['142.250.27.26'],
        resolvable: true,
        tested: true,
      },
    ]);
    assert.equal(healthyMx.status, 'PASS');
    assert.equal(healthyMx.resolvableCount, 1);
  });
});
