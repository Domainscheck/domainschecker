import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MAX_INPUT_CHARS,
  MAX_PER_SCAN,
  extractDomains,
  extractDomainsFromInput,
} from '../src/dsa/domainExtractor.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

describe('Shared Domain Extraction & Normalization Engine (domainExtractor)', () => {
  it('keeps API and Web domainExtractor.ts modules byte-for-byte synchronized', () => {
    const apiPath = path.resolve(__dirname, '../src/dsa/domainExtractor.ts');
    const webPath = path.resolve(__dirname, '../../web/src/utils/domainExtractor.ts');
    const apiSrc = fs.readFileSync(apiPath, 'utf8');
    const webSrc = fs.readFileSync(webPath, 'utf8');
    assert.equal(apiSrc, webSrc);
  });

  it('rejects company name lists at line granularity without splitting multi-word names', () => {
    const companyList = [
      '1. Apple',
      '2. Alphabet (Google)',
      '3. Microsoft',
      '4. NVIDIA',
      '6. TSMC (Taiwan Semiconductor)',
      '7. SpaceX',
      '8. Meta Platforms',
      '9. Anthropic',
      '10. Broadcom',
    ].join('\n');

    const res = extractDomains(companyList);
    assert.deepEqual(res.valid, []);
    assert.deepEqual(res.overflow, []);
    assert.equal(res.totalValidFound, 0);
    assert.equal(res.duplicatesRemoved, 0);
    assert.equal(res.emailsExtracted, 0);
    assert.equal(res.truncated, false);
    assert.equal(res.ignoredLines.length, 9);
    assert.equal(res.ignoredLines[4]?.raw, '6. TSMC (Taiwan Semiconductor)');
  });

  it('extracts mixed AI prose, Markdown links, HTML hrefs, CSV rows, and email addresses', () => {
    const prose =
      'Check [Stripe](https://stripe.com/docs), founder@example.com, and 1. https://VERCEL.COM:443/pricing?x=1';
    const res = extractDomains(prose);

    assert.deepEqual(res.valid, ['stripe.com', 'example.com', 'vercel.com']);
    assert.equal(res.totalValidFound, 3);
    assert.equal(res.emailsExtracted, 1);
    assert.equal(res.duplicatesRemoved, 0);
    assert.deepEqual(res.ignoredLines, []);

    const structured = [
      '<a href="https://cloudflare.com/dns">Cloudflare</a>',
      'Acme, https://acme.io/about#team, active',
      '* [GitHub](https://github.com/features)',
      'ops@mail.sub.example.co.uk; status=ok',
    ].join('\n');

    const structuredRes = extractDomains(structured);
    assert.deepEqual(structuredRes.valid, [
      'cloudflare.com',
      'acme.io',
      'github.com',
      'mail.sub.example.co.uk',
    ]);
    assert.equal(structuredRes.emailsExtracted, 1);
    assert.deepEqual(structuredRes.ignoredLines, []);
  });

  it('deduplicates preserving first-seen order and splits overflow beyond MAX_PER_SCAN = 10', () => {
    const lines = [
      'one.com',
      'two.com',
      'three.com',
      'https://ONE.COM/pricing', // duplicate 1
      'four.com',
      'five.com',
      'six.com',
      'seven.com',
      'two.com.', // duplicate 2
      'eight.com',
      'nine.com',
      'ten.com',
      'eleven.com', // overflow 1
      'twelve.com', // overflow 2
      'admin@three.com', // duplicate 3 (also extracted from email)
    ];

    const res = extractDomains(lines.join('\n'));
    assert.equal(res.valid.length, MAX_PER_SCAN);
    assert.deepEqual(res.valid, [
      'one.com',
      'two.com',
      'three.com',
      'four.com',
      'five.com',
      'six.com',
      'seven.com',
      'eight.com',
      'nine.com',
      'ten.com',
    ]);
    assert.deepEqual(res.overflow, ['eleven.com', 'twelve.com']);
    assert.equal(res.totalValidFound, 12);
    assert.equal(res.duplicatesRemoved, 3);
    assert.equal(res.emailsExtracted, 1);
    assert.equal(res.ignoredLines.length, 0);
  });

  it('blocks adversarial/SSRF inputs, strips zero-width chars, and caps 60KB payloads safely', () => {
    const adversarial = [
      'localhost',
      '127.0.0.1',
      '8.8.8.8',
      'http://[::1]',
      'http://[::1]:8080/admin',
      'printer.local',
      'intranet.internal',
      'router.lan',
      'nas.home',
      'reverse.arpa',
      'sandbox.example',
      'broken.invalid',
      'staging.test',
      '\u200Bexample.com',
      '“https://github.com/docs”',
      `${'a'.repeat(64)}.com`, // label > 63 chars
    ].join('\n');

    const res = extractDomains(adversarial);
    assert.deepEqual(res.valid, ['example.com', 'github.com']);
    assert.equal(res.totalValidFound, 2);
    assert.equal(res.ignoredLines.length, 14);

    // 60 KB adversarial payloads safely truncated at 50,000 chars in linear time (no ReDoS)
    const t0 = performance.now();
    const hugePayload = `${'x'.repeat(MAX_INPUT_CHARS + 10_000)}\nlate-domain.com`;
    const hugeRes = extractDomains(hugePayload);
    const hugeDots = extractDomains(`${'a.'.repeat(30_000)}com`);
    const hugeAt = extractDomains(`${'x'.repeat(49_990)}@a.com`);
    const elapsedMs = performance.now() - t0;

    assert.equal(hugeRes.truncated, true);
    assert.deepEqual(hugeRes.valid, []);
    assert.equal(hugeRes.ignoredLines.length, 1);
    assert.equal(hugeDots.truncated, true);
    assert.equal(hugeAt.truncated, false);
    assert.ok(elapsedMs < 250, `Expected linear-time extraction (<250ms), took ${elapsedMs.toFixed(1)}ms`);
  });

  it('normalizes IDN domains to lowercase ASCII Punycode', () => {
    const res = extractDomains('münchen.de\nhttps://MÜNCHEN.DE./kontakt');
    assert.deepEqual(res.valid, ['xn--mnchen-3ya.de']);
    assert.equal(res.duplicatesRemoved, 1);
    assert.equal(res.totalValidFound, 1);
  });

  it('supports string[] payloads identically via extractDomainsFromInput', () => {
    const res = extractDomainsFromInput([
      '1. https://stripe.com/docs',
      '6. TSMC (Taiwan Semiconductor)',
      'founder@vercel.com',
    ]);
    assert.deepEqual(res.valid, ['stripe.com', 'vercel.com']);
    assert.equal(res.emailsExtracted, 1);
    assert.equal(res.ignoredLines.length, 1);
  });
});
