import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  AVAILABILITY_GROUPS,
  CORE_TLDS,
  availabilityCache,
  checkFastAvailability,
  checkSingleAvailability,
  checkWaybackHistory,
  historyCache,
  parseAvailabilityQuery,
  streamAvailabilitySearch,
  type AvailabilityStreamEvent,
} from '../src/checks/availability.js';
import { buildServer } from '../src/server.js';

const cleanThreat = () => ({
  loaded: true,
  listed: false,
  sources: [] as string[],
  matches: [],
  feedsChecked: ['URLhaus', 'OpenPhish'],
  feedLastUpdated: new Date().toISOString(),
  feedAgeMinutes: 1,
  checkedAt: new Date().toISOString(),
});

describe('Domain Availability & History Check', () => {
  it('parses brand names, full domains, URLs, and rejects invalid inputs', () => {
    const brand = parseAvailabilityQuery('acme');
    assert.equal(brand.ok, true);
    assert.equal(brand.mode, 'brand');
    assert.equal(brand.primaryDomain, 'acme.com');
    assert.equal(brand.domains?.length, CORE_TLDS.length);
    assert.equal(brand.domains?.length, 18);
    assert.deepEqual(
      brand.domains,
      CORE_TLDS.map((tld) => `acme.${tld}`)
    );

    const fullDomain = parseAvailabilityQuery('https://www.acme.io/pricing?ref=1');
    assert.equal(fullDomain.ok, true);
    assert.equal(fullDomain.mode, 'domain');
    assert.equal(fullDomain.primaryDomain, 'acme.io');
    assert.equal(fullDomain.domains?.[0], 'acme.io');
    assert.equal(fullDomain.domains?.includes('acme.com'), true);
    assert.equal(fullDomain.domains?.length, CORE_TLDS.length);

    assert.equal(parseAvailabilityQuery('').ok, false);
    assert.equal(parseAvailabilityQuery('hello world').ok, false);
    assert.equal(parseAvailabilityQuery('192.168.1.1').ok, false);
  });

  it('distinguishes RDAP, WHOIS fallback, DNS fallback, and unknown with verificationSource', async () => {
    // 1. RDAP 404 + no DNS = available (RDAP)
    const avail = await checkSingleAvailability('free-example-12345.com', {
      isPrimary: true,
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsHasRecords: async () => false,
        whoisLookup: async () => ({ kind: 'error' }),
        threatChecker: cleanThreat,
        fetcher: async (url) => {
          if (url.includes('web.archive.org')) {
            return { ok: true, status: 200, json: async () => [] };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      },
    });
    assert.equal(avail.availability, 'available');
    assert.equal(avail.verificationSource, 'RDAP');
    assert.equal(avail.history.status, 'none');
    assert.equal(avail.safety.status, 'clean');
    assert.deepEqual(avail.safety.feedsChecked, ['URLhaus', 'OpenPhish']);

    // 2. RDAP 404 + active DNS = taken (DNS)
    const dnsTaken = await checkSingleAvailability('delayed-rdap.com', {
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsHasRecords: async () => true,
        whoisLookup: async () => ({ kind: 'error' }),
        threatChecker: cleanThreat,
        fetcher: async (url) => {
          if (url.includes('web.archive.org')) {
            return { ok: true, status: 200, json: async () => [] };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      },
    });
    assert.equal(dnsTaken.availability, 'taken');
    assert.equal(dnsTaken.verificationSource, 'DNS');

    // 3. RDAP 200 = taken (RDAP) with registrar and dates
    const rdapTaken = await checkSingleAvailability('taken-example.com', {
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsHasRecords: async () => true,
        whoisLookup: async () => ({ kind: 'error' }),
        threatChecker: () => ({
          ...cleanThreat(),
          listed: true,
          sources: ['URLhaus'],
        }),
        fetcher: async (url) => {
          if (url.includes('web.archive.org')) {
            return {
              ok: true,
              status: 200,
              json: async () => [['timestamp'], ['20180101000000'], ['20220601000000']],
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [
                { eventAction: 'registration', eventDate: '2018-01-01T00:00:00Z' },
                { eventAction: 'expiration', eventDate: '2029-01-01T00:00:00Z' },
              ],
              entities: [
                {
                  roles: ['registrar'],
                  vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]],
                },
              ],
            }),
          };
        },
      },
    });
    assert.equal(rdapTaken.availability, 'taken');
    assert.equal(rdapTaken.verificationSource, 'RDAP');
    assert.equal(rdapTaken.registrar, 'Example Registrar');
    assert.equal(rdapTaken.history.status, 'found');
    assert.equal(rdapTaken.safety.status, 'flagged');

    // 4. RDAP 429 -> WHOIS says "available" + DNS empty = available (WHOIS)
    const whoisAvail = await checkSingleAvailability('whois-free.io', {
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsHasRecords: async () => false,
        whoisLookup: async () => ({ kind: 'available' }),
        threatChecker: cleanThreat,
        fetcher: async (url) => {
          if (url.includes('web.archive.org')) {
            return { ok: true, status: 200, json: async () => [] };
          }
          return { ok: false, status: 429, json: async () => ({}) };
        },
      },
    });
    assert.equal(whoisAvail.availability, 'available');
    assert.equal(whoisAvail.verificationSource, 'WHOIS');

    // 5. RDAP 429 -> WHOIS says "taken" = taken (WHOIS)
    const whoisTaken = await checkSingleAvailability('whois-taken.io', {
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsHasRecords: async () => false,
        whoisLookup: async () => ({
          kind: 'taken',
          registrar: 'Namecheap',
          createdAt: '2020-01-01T00:00:00Z',
          expiresAt: '2028-01-01T00:00:00Z',
        }),
        threatChecker: cleanThreat,
        fetcher: async (url) => {
          if (url.includes('web.archive.org')) {
            return { ok: true, status: 200, json: async () => [] };
          }
          return { ok: false, status: 429, json: async () => ({}) };
        },
      },
    });
    assert.equal(whoisTaken.availability, 'taken');
    assert.equal(whoisTaken.verificationSource, 'WHOIS');
    assert.equal(whoisTaken.registrar, 'Namecheap');

    // 6. RDAP 429 + WHOIS error + no DNS = unknown (NONE, never guessed available)
    const unknown = await checkSingleAvailability('rate-limited.com', {
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsHasRecords: async () => false,
        whoisLookup: async () => ({ kind: 'error' }),
        threatChecker: cleanThreat,
        fetcher: async (url) => {
          if (url.includes('web.archive.org')) {
            return { ok: false, status: 503, json: async () => ({}) };
          }
          return { ok: false, status: 429, json: async () => ({}) };
        },
      },
    });
    assert.equal(unknown.availability, 'unknown');
    assert.equal(unknown.verificationSource, 'NONE');
    assert.equal(unknown.history.status, 'unavailable');

    // 7. RDAP 404 + DNS error/timeout = unknown (NONE, NEVER falsely available)
    const dnsError = await checkSingleAvailability('stale-rdap-timeout.co', {
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsCheck: async () => 'error',
        whoisLookup: async () => ({ kind: 'error' }),
        threatChecker: cleanThreat,
        fetcher: async (url) => {
          if (url.includes('web.archive.org')) {
            return { ok: true, status: 200, json: async () => [] };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      },
    });
    assert.equal(dnsError.availability, 'unknown');
    assert.equal(dnsError.verificationSource, 'NONE');
  });

  it('parses Wayback CDX responses accurately including capped results', async () => {
    const cappedRows = [
      ['timestamp'],
      ...Array.from({ length: 200 }, (_, i) => [`${2005 + (i % 18)}0101000000`]),
    ];
    const found = await checkWaybackHistory('oldsite.com', async () => ({
      ok: true,
      status: 200,
      json: async () => cappedRows,
    }));
    assert.equal(found.status, 'found');
    assert.equal(found.firstYear, 2005);
    assert.equal(found.lastYear, 2022);
    assert.equal(found.archivedMonths, 200);
    assert.equal(found.capped, true);

    const none = await checkWaybackHistory('brandnewsite.com', async () => ({
      ok: true,
      status: 200,
      json: async () => [['timestamp']],
    }));
    assert.equal(none.status, 'none');

    const failed = await checkWaybackHistory('slowsite.com', async () => {
      throw new Error('timeout');
    });
    assert.equal(failed.status, 'unavailable');
  });

  it('streams meta, availability, history, and done events in order', async () => {
    const events: AvailabilityStreamEvent[] = [];
    await streamAvailabilitySearch(
      {
        mode: 'brand',
        normalizedQuery: 'acme',
        primaryDomain: 'acme.com',
        domains: ['acme.com', 'acme.io'],
      },
      (ev) => events.push(ev),
      {
        bypassCache: true,
        deps: {
          rdapBaseUrlLookup: () => 'https://rdap.example/',
          dnsHasRecords: async () => false,
          whoisLookup: async () => ({ kind: 'error' }),
          threatChecker: cleanThreat,
          fetcher: async (url) => {
            if (url.includes('web.archive.org')) {
              return { ok: true, status: 200, json: async () => [['timestamp'], ['20210101000000']] };
            }
            return { ok: false, status: 404, json: async () => ({}) };
          },
        },
      }
    );

    assert.equal(events[0]?.type, 'meta');
    assert.equal(events[events.length - 1]?.type, 'done');
    assert.equal(events.filter((e) => e.type === 'availability').length, 2);
    const historyEvents = events.filter((e) => e.type === 'history');
    assert.equal(historyEvents.length, 1);
    assert.equal(historyEvents[0]?.type === 'history' ? historyEvents[0].domain : null, 'acme.com');
  });

  it('validates /api/v1/availability and /history bad requests with HTTP 400', async () => {
    availabilityCache.clear();
    historyCache.clear();
    const app = await buildServer({ skipRemoteBootstrap: true, logger: false });
    try {
      const missing = await app.inject({ method: 'GET', url: '/api/v1/availability' });
      assert.equal(missing.statusCode, 400);

      const invalid = await app.inject({
        method: 'GET',
        url: '/api/v1/availability?query=not%20a%20domain!!!',
      });
      assert.equal(invalid.statusCode, 400);

      const missingHist = await app.inject({ method: 'GET', url: '/api/v1/availability/history' });
      assert.equal(missingHist.statusCode, 400);

      const invalidHist = await app.inject({
        method: 'GET',
        url: '/api/v1/availability/history?domain=not%20valid!!!',
      });
      assert.equal(invalidHist.statusCode, 400);

      const invalidGroup = await app.inject({
        method: 'GET',
        url: '/api/v1/availability?query=acme&group=invalid',
      });
      assert.equal(invalidGroup.statusCode, 400);
    } finally {
      await app.close();
    }
  });

  it('supports 5 unique curated extension groups totaling 78 TLDs', () => {
    const allTlds = Object.values(AVAILABILITY_GROUPS).flat();
    assert.equal(allTlds.length, 78);
    assert.equal(new Set(allTlds).size, 78);

    const shop = parseAvailabilityQuery('acme', 'shop');
    assert.equal(shop.ok, true);
    assert.equal(shop.domains?.length, 15);
    assert.deepEqual(shop.domains, AVAILABILITY_GROUPS.shop.map((t) => `acme.${t}`));

    const biz = parseAvailabilityQuery('acme.com', 'business');
    assert.equal(biz.ok, true);
    assert.equal(biz.domains?.length, 15);
    assert.deepEqual(biz.domains, AVAILABILITY_GROUPS.business.map((t) => `acme.${t}`));
  });

  it('ALWAYS emits primaryDomain first even when secondary domains are faster', async () => {
    const events: AvailabilityStreamEvent[] = [];
    await streamAvailabilitySearch(
      {
        mode: 'brand',
        normalizedQuery: 'prioritytest',
        primaryDomain: 'prioritytest.com',
        domains: ['prioritytest.com', 'prioritytest.io', 'prioritytest.net'],
      },
      (ev) => events.push(ev),
      {
        bypassCache: true,
        skipPrimaryHistory: true,
        deps: {
          rdapBaseUrlLookup: () => 'https://rdap.example/',
          dnsCheck: async () => 'nxdomain',
          whoisLookup: async () => ({ kind: 'error' }),
          threatChecker: cleanThreat,
          fetcher: async (url) => {
            if (url.includes('prioritytest.com')) {
              await new Promise((r) => setTimeout(r, 80));
            }
            return { ok: false, status: 404, json: async () => ({}) };
          },
        },
      }
    );

    const availEvents = events.filter(
      (e): e is Extract<AvailabilityStreamEvent, { type: 'availability' }> =>
        e.type === 'availability'
    );
    assert.equal(availEvents.length, 3);
    assert.equal(availEvents[0]?.data.domain, 'prioritytest.com');
  });

  it('uses DNS fast path on secondary extensions to skip RDAP when taken, while verifying NXDOMAIN via RDAP', async () => {
    let rdapCalls = 0;
    const taken = await checkFastAvailability('fast-taken.net', {
      preferDnsFastPath: true,
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsCheck: async () => 'has_records',
        whoisLookup: async () => ({ kind: 'error' }),
        threatChecker: cleanThreat,
        fetcher: async () => {
          rdapCalls++;
          return { ok: false, status: 500, json: async () => ({}) };
        },
      },
    });
    assert.equal(taken.availability, 'taken');
    assert.equal(taken.verificationSource, 'DNS');
    assert.equal(rdapCalls, 0);

    const free = await checkFastAvailability('fast-free-9911.net', {
      preferDnsFastPath: true,
      deps: {
        rdapBaseUrlLookup: () => 'https://rdap.example/',
        dnsCheck: async () => 'nxdomain',
        whoisLookup: async () => ({ kind: 'error' }),
        threatChecker: cleanThreat,
        fetcher: async () => {
          rdapCalls++;
          return { ok: false, status: 404, json: async () => ({}) };
        },
      },
    });
    assert.equal(free.availability, 'available');
    assert.equal(free.verificationSource, 'RDAP');
    assert.equal(rdapCalls, 1);
  });

  it('stops secondary lookups immediately when AbortSignal is aborted', async () => {
    const controller = new AbortController();
    const events: AvailabilityStreamEvent[] = [];
    let fetchCount = 0;

    await streamAvailabilitySearch(
      {
        mode: 'brand',
        normalizedQuery: 'aborttest',
        primaryDomain: 'aborttest.com',
        domains: ['aborttest.com', 'aborttest.net', 'aborttest.org', 'aborttest.io'],
      },
      (ev) => {
        events.push(ev);
        if (ev.type === 'availability' && ev.data.domain === 'aborttest.com') {
          controller.abort();
        }
      },
      {
        bypassCache: true,
        skipPrimaryHistory: true,
        signal: controller.signal,
        deps: {
          rdapBaseUrlLookup: () => 'https://rdap.example/',
          dnsCheck: async () => 'nxdomain',
          whoisLookup: async () => ({ kind: 'error' }),
          threatChecker: cleanThreat,
          fetcher: async () => {
            fetchCount++;
            return { ok: false, status: 404, json: async () => ({}) };
          },
        },
      }
    );

    assert.equal(fetchCount, 1);
    assert.equal(events.filter((e) => e.type === 'availability').length, 1);
    assert.equal(events.filter((e) => e.type === 'done').length, 0);
  });
});
