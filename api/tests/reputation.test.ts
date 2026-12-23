import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SafeBrowsingClient } from '../src/data/safeBrowsing.js';
import { threatIntel } from '../src/data/threatIntel.js';
import {
  checkDnsThreatFilters,
  encodeDnsAQuery,
  parseDnsWireHeader,
} from '../src/checks/dnsThreatFilters.js';
import { checkCertHistory } from '../src/checks/certHistory.js';
import { checkWaybackHistory } from '../src/checks/availability.js';
import { computePreBuyVerdict } from '../src/checks/preBuyVerdict.js';
import { buildServer } from '../src/server.js';

describe('SafeBrowsingClient (Google Web Risk & Safe Browsing)', () => {
  it('returns unavailable with Transparency Report link when unconfigured', async () => {
    const client = new SafeBrowsingClient();
    const res = await client.check('example.com', {
      webRiskApiKey: '',
      safeBrowsingApiKey: '',
      allowNonCommercial: false,
      fetcher: async () => {
        throw new Error('should not be called');
      },
    });
    assert.equal(res.status, 'unavailable');
    assert.equal(res.provider, 'none');
    assert.ok(res.transparencyReportUrl.includes('transparencyreport.google.com'));
    assert.ok(res.transparencyReportUrl.includes('example.com'));
  });

  it('refuses Safe Browsing v4 key unless non-commercial flag is explicitly enabled', async () => {
    const client = new SafeBrowsingClient();
    const res = await client.check('example.com', {
      webRiskApiKey: '',
      safeBrowsingApiKey: 'test-sb-key',
      allowNonCommercial: false,
      fetcher: async () => {
        throw new Error('should not be called');
      },
    });
    assert.equal(res.status, 'unavailable');
    assert.equal(res.provider, 'none');
  });

  it('handles clean and flagged Google Web Risk responses', async () => {
    const client = new SafeBrowsingClient();
    const clean = await client.check('clean.example', {
      webRiskApiKey: 'test-key',
      fetcher: async () => ({
        ok: true,
        status: 200,
        json: async () => ({}),
      }),
    });
    assert.equal(clean.status, 'clean');
    assert.equal(clean.provider, 'google_web_risk');
    assert.equal(clean.threats.length, 0);

    const expireIso = new Date(Date.now() + 60_000).toISOString();
    const flagged = await client.check('bad.example', {
      webRiskApiKey: 'test-key',
      fetcher: async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          threat: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING'],
            expireTime: expireIso,
          },
        }),
      }),
    });
    assert.equal(flagged.status, 'flagged');
    assert.deepEqual(flagged.threats, ['MALWARE', 'SOCIAL_ENGINEERING']);
    assert.equal(flagged.expireTime, expireIso);
  });

  it('opens circuit breaker on HTTP 429 quota error', async () => {
    const client = new SafeBrowsingClient();
    let calls = 0;
    const now = Date.now();

    const first = await client.check('quota.example', {
      webRiskApiKey: 'test-key',
      nowMs: () => now,
      fetcher: async () => {
        calls++;
        return { ok: false, status: 429, json: async () => ({ error: 'quota' }) };
      },
    });
    assert.equal(first.status, 'unavailable');
    assert.equal(calls, 1);

    const second = await client.check('quota2.example', {
      webRiskApiKey: 'test-key',
      nowMs: () => now + 10_000,
      fetcher: async () => {
        calls++;
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });
    assert.equal(second.status, 'unavailable');
    assert.equal(calls, 1); // Short-circuited by circuit breaker
  });

  it('enforces hard daily and monthly caps and resets daily counter on UTC day rollover', async () => {
    const client = new SafeBrowsingClient({ dailyCap: 2, monthlyCap: 3 });
    let calls = 0;
    let nowMs = Date.parse('2026-12-23T12:00:00Z');
    const mockFetcher = async () => {
      calls++;
      return { ok: true, status: 200, json: async () => ({}) };
    };

    const r1 = await client.check('one.example', {
      webRiskApiKey: 'test-key',
      nowMs: () => nowMs,
      fetcher: mockFetcher,
    });
    const r2 = await client.check('two.example', {
      webRiskApiKey: 'test-key',
      nowMs: () => nowMs,
      fetcher: mockFetcher,
    });
    const r3Blocked = await client.check('three.example', {
      webRiskApiKey: 'test-key',
      nowMs: () => nowMs,
      fetcher: mockFetcher,
    });

    assert.equal(r1.status, 'clean');
    assert.equal(r2.status, 'clean');
    assert.equal(r3Blocked.status, 'unavailable');
    assert.equal(calls, 2);

    // Advance to next UTC day -> daily counter resets, monthly allows 1 more (reaching 3/3)
    nowMs = Date.parse('2026-12-24T01:00:00Z');
    const r4 = await client.check('four.example', {
      webRiskApiKey: 'test-key',
      nowMs: () => nowMs,
      fetcher: mockFetcher,
    });
    const r5MonthlyBlocked = await client.check('five.example', {
      webRiskApiKey: 'test-key',
      nowMs: () => nowMs,
      fetcher: mockFetcher,
    });
    assert.equal(r4.status, 'clean');
    assert.equal(r5MonthlyBlocked.status, 'unavailable');
    assert.equal(calls, 3);
  });
});

describe('ThreatIntelIndex Phishing Army Feed', () => {
  it('matches exact and parent domains seeded from Phishing Army', () => {
    threatIntel.seedForTest([], [], new Date().toISOString(), ['phish-demo.example']);
    const hitExact = threatIntel.check('phish-demo.example');
    assert.equal(hitExact.listed, true);
    assert.ok(hitExact.sources.includes('Phishing Army'));
    assert.ok(hitExact.feedsChecked.includes('Phishing Army'));

    const hitSub = threatIntel.check('login.phish-demo.example');
    assert.equal(hitSub.listed, true);
    assert.ok(hitSub.sources.includes('Phishing Army'));

    const clean = threatIntel.check('safe-domain.example');
    assert.equal(clean.listed, false);
  });
});

describe('DNS Threat Filters (Cloudflare 1.1.1.2 & Quad9 9.9.9.9)', () => {
  it('flags Cloudflare 0.0.0.0, Quad9 NXDOMAIN (no authority), and AdGuard 0.0.0.0 on active domain', async () => {
    const res = await checkDnsThreatFilters('malware-test.example', {
      fetcher: async (url) => {
        if (url.includes('security.cloudflare-dns.com')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ Status: 0, Answer: [{ type: 1, data: '0.0.0.0' }] }),
          };
        }
        if (url.includes('dns.adguard-dns.com')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ Status: 0, Answer: [{ type: 1, data: '0.0.0.0' }] }),
          };
        }
        if (url.includes('dns.quad9.net')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ Status: 3 }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }),
        };
      },
    });

    assert.equal(res.status, 'blocked');
    assert.equal(res.blockedBy.length, 3);
    assert.ok(res.blockedBy.includes('AdGuard Security DNS'));
  });

  it('does NOT false-positive on unregistered NXDOMAIN domains', async () => {
    const res = await checkDnsThreatFilters('unregistered-free-domain-9999.com', {
      fetcher: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ Status: 3, Authority: [{ type: 6, data: 'a.gtld-servers.net.' }] }),
      }),
    });

    assert.equal(res.status, 'clean');
    assert.equal(res.blockedBy.length, 0);
    const q9 = res.providers.find((p) => p.provider.includes('Quad9'));
    assert.equal(q9?.status, 'not_applicable');
  });

  it('returns unavailable when all DoH resolvers fail', async () => {
    const res = await checkDnsThreatFilters('timeout.example', {
      fetcher: async () => {
        throw new Error('network error');
      },
    });
    assert.equal(res.status, 'unavailable');
  });

  it('encodes valid RFC 8484 DNS A queries and parses wire response headers', () => {
    const wire = encodeDnsAQuery('Example.COM.');
    assert.equal(wire.readUInt16BE(0), 0x0000); // ID=0 per RFC 8484
    assert.equal(wire.readUInt16BE(2), 0x0100); // RD=1
    assert.equal(wire.readUInt16BE(4), 1); // QDCOUNT=1
    assert.equal(wire[12], 7); // "example"
    assert.equal(wire.subarray(13, 20).toString('ascii'), 'example');
    assert.equal(wire[20], 3); // "com"
    assert.equal(wire.subarray(21, 24).toString('ascii'), 'com');
    assert.equal(wire[24], 0); // terminator
    assert.equal(wire.readUInt16BE(25), 1); // QTYPE=A
    assert.equal(wire.readUInt16BE(27), 1); // QCLASS=IN

    const okResp = Buffer.alloc(12);
    okResp.writeUInt16BE(0x8180, 2); // QR=1, RD=1, RA=1, RCODE=0
    okResp.writeUInt16BE(2, 6); // ANCOUNT=2
    okResp.writeUInt16BE(0, 8); // NSCOUNT=0
    assert.deepEqual(parseDnsWireHeader(okResp), { rcode: 0, ancount: 2, nscount: 0 });

    const nxResp = Buffer.alloc(12);
    nxResp.writeUInt16BE(0x8183, 2); // RCODE=3 (NXDOMAIN)
    nxResp.writeUInt16BE(0, 6); // ANCOUNT=0
    nxResp.writeUInt16BE(1, 8); // NSCOUNT=1 (SOA authority)
    assert.deepEqual(parseDnsWireHeader(nxResp), { rcode: 3, ancount: 0, nscount: 1 });

    assert.equal(parseDnsWireHeader(Buffer.alloc(11)), null);
  });
});

describe('Certificate Transparency History (ctlogs.dev + Cert Spotter fallback)', () => {
  it('parses ctlogs.dev { rows } responses and links to ctlogs.dev', async () => {
    const res = await checkCertHistory('example.com', {
      fetcher: async (url) => {
        assert.ok(url.startsWith('https://ctlogs.dev/search?'));
        return {
          ok: true,
          status: 200,
          json: async () => ({
            rows: [
              {
                not_before: '2020-05-01T00:00:00Z',
                match: 'example.com',
                matches: ['example.com', '*.blog.example.com', 'www.example.com'],
              },
              {
                not_before: '2026-11-24T23:48:34Z',
                match: 'api.example.com',
                matches: ['api.example.com'],
              },
            ],
          }),
        };
      },
    });

    assert.equal(res.status, 'found');
    assert.equal(res.totalCerts, 2);
    assert.equal(res.firstYear, 2020);
    assert.equal(res.lastYear, 2026);
    assert.equal(res.uniqueSubdomainCount, 2);
    assert.deepEqual(res.sampleSubdomains, ['api.example.com', 'blog.example.com']);
    assert.equal(res.crtShUrl, 'https://ctlogs.dev/search?q=example.com');
  });

  it('falls back to Cert Spotter when ctlogs.dev returns HTTP 503', async () => {
    const res = await checkCertHistory('fallback.example', {
      fetcher: async (url) => {
        if (url.includes('ctlogs.dev')) {
          return { ok: false, status: 503, json: async () => ({}) };
        }
        assert.ok(url.includes('api.certspotter.com/v1/issuances'));
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              not_before: '2025-01-10T00:00:00Z',
              dns_names: ['*.app.fallback.example', 'fallback.example'],
            },
          ],
        };
      },
    });

    assert.equal(res.status, 'found');
    assert.equal(res.totalCerts, 1);
    assert.equal(res.uniqueSubdomainCount, 1);
    assert.deepEqual(res.sampleSubdomains, ['app.fallback.example']);
    assert.equal(res.crtShUrl, 'https://ctlogs.dev/search?q=fallback.example');
  });

  it('deduplicates legacy crt.sh wildcards/subdomains and flags subdomain bursts >= 25', async () => {
    const entries = Array.from({ length: 28 }, (_, i) => ({
      not_before: i === 0 ? '2019-03-01T00:00:00' : '2024-06-15T00:00:00',
      name_value: `*.sub${i}.example.com\nwww.example.com\nexample.com`,
      common_name: `sub${i}.example.com`,
    }));

    const res = await checkCertHistory('example.com', {
      fetcher: async () => ({
        ok: true,
        status: 200,
        json: async () => entries,
      }),
    });

    assert.equal(res.status, 'found');
    assert.equal(res.totalCerts, 28);
    assert.equal(res.firstYear, 2019);
    assert.equal(res.lastYear, 2024);
    assert.equal(res.uniqueSubdomainCount, 28);
    assert.equal(res.hasSubdomainBurst, true);
    assert.equal(res.sampleSubdomains.length, 8);
  });

  it('returns unavailable when both CT providers return HTTP 503', async () => {
    const res = await checkCertHistory('down.example', {
      fetcher: async () => ({ ok: false, status: 503, json: async () => [] }),
    });
    assert.equal(res.status, 'unavailable');
    assert.ok(res.crtShUrl.includes('ctlogs.dev/search?q=down.example'));
  });
});

describe('Enhanced Wayback CDX Spam & Redirect Detection', () => {
  it('detects spam URL path patterns and elevated redirect ratio', async () => {
    const res = await checkWaybackHistory('burned.example', async () => ({
      ok: true,
      status: 200,
      json: async () => [
        ['timestamp', 'original', 'statuscode'],
        ['20200101000000', 'http://burned.example/online-casino', '301'],
        ['20200201000000', 'http://burned.example/buy-viagra-now', '302'],
        ['20200301000000', 'http://burned.example/slots-bonus', '301'],
        ['20200401000000', 'http://burned.example/payday-loan', '301'],
        ['20200501000000', 'http://burned.example/index.html', '200'],
      ],
    }));

    assert.equal(res.status, 'found');
    assert.equal(res.totalCaptures, 5);
    assert.equal(res.archivedMonths, 5);
    assert.equal(res.suspiciousPathCount, 4);
    assert.equal(res.redirectRatio, 0.8);
    assert.ok((res.suspiciousSignals?.length ?? 0) >= 2);
  });
});

describe('Pre-Buy Verdict Synthesizer', () => {
  const cleanBase = {
    safety: { status: 'clean' as const, sources: [] as string[], note: 'clean' },
    safeBrowsing: {
      status: 'unavailable' as const,
      provider: 'none' as const,
      threats: [] as [],
      note: 'not configured',
    },
    dnsThreatFilters: { status: 'clean' as const, blockedBy: [] as string[], note: 'clean' },
    history: {
      status: 'none' as const,
      firstYear: null,
      lastYear: null,
      suspiciousPathCount: 0,
      redirectRatio: null,
      note: 'none',
    },
    certHistory: {
      status: 'none' as const,
      totalCerts: 0,
      uniqueSubdomainCount: 0,
      hasSubdomainBurst: false,
      firstYear: null,
      lastYear: null,
      note: 'none',
    },
  };

  it('returns clean when active checks pass even if Google Web Risk API is unconfigured', () => {
    const v = computePreBuyVerdict(cleanBase);
    assert.equal(v.level, 'clean');
  });

  it('returns high_risk on Google Safe Browsing flag or DNS filter block or spam paths', () => {
    const v1 = computePreBuyVerdict({
      ...cleanBase,
      safeBrowsing: {
        status: 'flagged',
        provider: 'google_web_risk',
        threats: ['MALWARE'],
        note: 'Flagged by Google Safe Browsing (Web Risk): Malware.',
      },
    });
    assert.equal(v1.level, 'high_risk');

    const v2 = computePreBuyVerdict({
      ...cleanBase,
      dnsThreatFilters: {
        status: 'blocked',
        blockedBy: ['Quad9 (9.9.9.9)'],
        note: 'Blocked by Quad9.',
      },
    });
    assert.equal(v2.level, 'high_risk');

    const v3 = computePreBuyVerdict({
      ...cleanBase,
      history: {
        ...cleanBase.history,
        status: 'found',
        firstYear: 2021,
        lastYear: 2022,
        suspiciousPathCount: 5,
      },
    });
    assert.equal(v3.level, 'high_risk');
  });

  it('returns review when clean otherwise but archive or cert history exists', () => {
    const v = computePreBuyVerdict({
      ...cleanBase,
      history: {
        ...cleanBase.history,
        status: 'found',
        firstYear: 2018,
        lastYear: 2022,
      },
    });
    assert.equal(v.level, 'review');
  });

  it('returns incomplete when 2+ active checks are unavailable', () => {
    const v = computePreBuyVerdict({
      ...cleanBase,
      dnsThreatFilters: { status: 'unavailable', blockedBy: [], note: 'timeout' },
      certHistory: { ...cleanBase.certHistory, status: 'unavailable' },
    });
    assert.equal(v.level, 'incomplete');
  });
});

describe('API routes /api/v1/safe-browsing & /api/v1/prebuy', () => {
  it('validates missing/invalid domain parameters and exposes safeBrowsing in /health', async () => {
    const app = await buildServer({ skipRemoteBootstrap: true, logger: false, isProduction: false });
    try {
      const healthRes = await app.inject({ method: 'GET', url: '/health' });
      assert.equal(healthRes.statusCode, 200);
      const health = healthRes.json() as { safeBrowsing?: { configured: boolean } };
      assert.equal(typeof health.safeBrowsing?.configured, 'boolean');

      const badSb = await app.inject({ method: 'GET', url: '/api/v1/safe-browsing?domain=not_a_domain' });
      assert.equal(badSb.statusCode, 400);

      const missingSb = await app.inject({ method: 'GET', url: '/api/v1/safe-browsing' });
      assert.equal(missingSb.statusCode, 400);

      const badPre = await app.inject({ method: 'GET', url: '/api/v1/prebuy?domain=127.0.0.1' });
      assert.equal(badPre.statusCode, 400);
    } finally {
      await app.close();
    }
  });
});
