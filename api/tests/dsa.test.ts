import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { LruCache } from '../src/dsa/lruCache.js';
import { runWorkerPool, TimeoutError, withTimeout } from '../src/dsa/workerPool.js';
import { SlidingWindowRateLimiter } from '../src/dsa/rateLimiter.js';
import { sanitizeDomain, sanitizeDomainBatch } from '../src/dsa/sanitizer.js';
import { detectMailProvider } from '../src/data/mxProviders.js';

describe('LruCache (O(1) Doubly-Linked List + Map)', () => {
  it('evicts least-recently-used entry at capacity', () => {
    const cache = new LruCache<string, number>({
      maxCapacity: 3,
      ttlMs: 60_000,
      sweepIntervalMs: 0,
    });

    cache.set('a', 1);
    cache.set('b', 2);
    cache.set('c', 3);
    // Touch 'a' so 'b' becomes LRU
    assert.equal(cache.get('a'), 1);

    cache.set('d', 4);
    assert.equal(cache.size, 3);
    assert.equal(cache.get('b'), undefined);
    assert.equal(cache.get('a'), 1);
    assert.equal(cache.get('c'), 3);
    assert.equal(cache.get('d'), 4);
    assert.equal(cache.stats().evictions, 1);
    cache.destroy();
  });

  it('expires entries lazily on get and via periodic pruneExpired', () => {
    const cache = new LruCache<string, string>({
      maxCapacity: 10,
      ttlMs: 1_000,
      sweepIntervalMs: 0,
    });

    const t0 = 10_000;
    cache.set('x', 'hello', 500, t0);
    cache.set('y', 'world', 2_000, t0);

    assert.equal(cache.get('x', t0 + 499), 'hello');
    assert.equal(cache.get('x', t0 + 500), undefined);
    assert.equal(cache.size, 1);

    const pruned = cache.pruneExpired(t0 + 2_500);
    assert.equal(pruned, 1);
    assert.equal(cache.size, 0);
    cache.destroy();
  });
});

describe('WorkerPool & Timeout Guard', () => {
  it('never exceeds maxConcurrency = 5 and preserves order', async () => {
    const items = Array.from({ length: 15 }, (_, i) => i);
    let active = 0;
    let maxObserved = 0;

    const results = await runWorkerPool(items, 5, async (item) => {
      active++;
      maxObserved = Math.max(maxObserved, active);
      await new Promise((r) => setTimeout(r, 10));
      active--;
      return item * 2;
    });

    assert.ok(maxObserved <= 5, `Observed concurrency ${maxObserved} > 5`);
    assert.deepEqual(
      results,
      items.map((x) => x * 2)
    );
  });

  it('aborts tasks exceeding timeout', async () => {
    let aborted = false;
    await assert.rejects(
      () =>
        withTimeout(
          (signal) =>
            new Promise((_resolve, reject) => {
              signal.addEventListener('abort', () => {
                aborted = true;
                reject(new Error('aborted'));
              });
            }),
          30,
          'slow-module'
        ),
      TimeoutError
    );
    assert.equal(aborted, true);
  });
});

describe('SlidingWindowRateLimiter', () => {
  it('enforces exact limit within window and resets after window slides', () => {
    const limiter = new SlidingWindowRateLimiter({
      limit: 3,
      windowMs: 10_000,
      pruneIntervalMs: 0,
    });

    const t0 = 100_000;
    assert.equal(limiter.consume('1.2.3.4', t0).allowed, true);
    assert.equal(limiter.consume('1.2.3.4', t0 + 100).allowed, true);
    assert.equal(limiter.consume('1.2.3.4', t0 + 200).allowed, true);

    const blocked = limiter.consume('1.2.3.4', t0 + 300);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.remaining, 0);
    assert.ok(blocked.retryAfterSec >= 1);

    // Different IP is unaffected
    assert.equal(limiter.consume('5.6.7.8', t0 + 300).allowed, true);

    // After 2 windows, stale buckets prune cleanly
    const pruned = limiter.pruneStale(t0 + 25_000);
    assert.equal(pruned, 2);
    assert.equal(limiter.size, 0);
    limiter.destroy();
  });
});

describe('Single-Pass Domain Sanitizer', () => {
  it('strips protocols, ports, paths, converts IDN to Punycode, and blocks private TLDs/IPs', () => {
    assert.deepEqual(sanitizeDomain('HTTPS://Example.COM:443/path?x=1#top'), {
      ok: true,
      domain: 'example.com',
    });
    assert.deepEqual(sanitizeDomain('münchen.de.'), {
      ok: true,
      domain: 'xn--mnchen-3ya.de',
    });
    assert.deepEqual(sanitizeDomain('user@sub.domain.org'), {
      ok: true,
      domain: 'sub.domain.org',
    });

    assert.equal(sanitizeDomain('127.0.0.1').ok, false);
    assert.equal(sanitizeDomain('localhost').ok, false);
    assert.equal(sanitizeDomain('printer.local').ok, false);
    assert.equal(sanitizeDomain('-bad-.com').ok, false);

    // Bare integers like "1." must NOT be misclassified as IPv4 addresses via WHATWG domainToASCII
    const bareNum = sanitizeDomain('1.');
    assert.equal(bareNum.ok, false);
    assert.match(bareNum.reason ?? '', /TLD/i);
  });

  it('strips numbered and bulleted list prefixes cleanly without counting markers as domains', () => {
    const pasted = [
      '1. googleapis.com',
      '2. google.com',
      '3) facebook.com',
      '- instagram.com',
      '* cloudflare.com',
      '• github.com',
    ].join('\n');

    const batch = sanitizeDomainBatch(pasted);
    assert.deepEqual(batch.valid, [
      'googleapis.com',
      'google.com',
      'facebook.com',
      'instagram.com',
      'cloudflare.com',
      'github.com',
    ]);
    assert.equal(batch.invalid.length, 0);
  });

  it('deduplicates and hard-caps batch at 10 domains', () => {
    const raw = [
      'example.com',
      'https://example.com/about',
      'not-a-domain',
      ...Array.from({ length: 30 }, (_, i) => `site${i}.example.org`),
    ].join('\n');

    const batch = sanitizeDomainBatch(raw);
    assert.equal(batch.valid.length, 10);
    assert.equal(batch.duplicateCount, 1);
    assert.equal(batch.truncatedCount, 21);
    assert.equal(batch.invalid.length, 1);
  });
});

describe('MX Provider Suffix Index', () => {
  it('identifies major mail providers in O(1)', () => {
    assert.equal(detectMailProvider('aspmx.l.google.com'), 'Google Workspace');
    assert.equal(detectMailProvider('acme-com.mail.protection.outlook.com'), 'Microsoft 365');
    assert.equal(detectMailProvider('mx.zoho.eu'), 'Zoho Mail');
    assert.equal(detectMailProvider('mail.protonmail.ch'), 'Proton Mail');
    assert.equal(detectMailProvider('in1-smtp.messagingengine.com'), 'Fastmail');
    assert.equal(detectMailProvider('mail.custom-selfhosted.example'), null);
  });
});
